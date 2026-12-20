"""Cisco ASA Site-to-Site IPsec VPN & Remote-Access Planning for FortiOS 7.4.6."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAFGMigrationOptions
from ..semantics.address_space import AddressSpace, TriState
from ..target.capabilities import (
    SUPPORTED_DH_GROUPS,
    SUPPORTED_IKE_ENCRYPTION,
    SUPPORTED_IKE_INTEGRITY,
    SUPPORTED_IPSEC_ENCRYPTION,
    SUPPORTED_IPSEC_INTEGRITY,
)
from .naming import DeterministicNamingRegistry
from .objects import ObjectPlanResult, resolve_endpoint_to_target
from .routes import RoutePlanResult
from .services import ServicePlanResult, resolve_acl_service_to_target
from .source_scope import ScopedASAConfig
from .topology import TopologyPlanResult


@dataclass(frozen=True, slots=True)
class VPNSelectorIntent:
    tunnel_name: str
    phase2_name: str
    local_space: AddressSpace
    remote_space: AddressSpace
    local_target_addr: str | None
    remote_target_addr: str | None
    protocol: int | None
    src_port: int | None
    dst_port: int | None
    dependencies: tuple[str, ...] = ()


@dataclass
class VPNPlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    selector_intents: list[VPNSelectorIntent] = field(default_factory=list)
    security_policy_items: list[PlannedItem] = field(default_factory=list)
    vpn_spaces: list[tuple[str, AddressSpace, str]] = field(default_factory=list)
    vpn_item_ids_by_space: list[tuple[str, AddressSpace]] = field(default_factory=list)


def _sysopt_permit_vpn_enabled(scoped: ScopedASAConfig) -> bool:
    """ASA defaults to `sysopt connection permit-vpn` enabled unless explicitly negated."""
    setting = True
    for ms in scoped.management_settings:
        if (getattr(ms, "setting", "") or "").lower() == "sysopt connection permit-vpn":
            if getattr(ms, "enabled", None) is not None:
                setting = bool(ms.enabled)
    return setting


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


def _normalize_ike_version(raw: Any) -> str:
    s = str(raw or "1").strip().lower()
    if "2" in s:
        return "2"
    return "1"


def _select_ike_proposal(scoped: ScopedASAConfig, ike_version: str) -> tuple[str | None, str | None, str | None, int | None, str | None]:
    """Return (proposal_str, dh_group, auth_method, lifetime_seconds, error)."""
    matching = [
        p
        for p in scoped.ike_policies
        if _normalize_ike_version(getattr(p, "version", "1")) == ike_version
    ]
    if not matching:
        return None, None, None, None, f"No ASA IKEv{ike_version} policy found."
    if len(matching) != 1:
        return None, None, None, None, "Multiple IKE policies require peer-specific proposal review."
    pol = matching[0]
    if any(len(getattr(pol, field, ()) or ()) > 1 for field in ("encryption_algorithms", "integrity_algorithms", "hash_algorithms", "dh_groups")):
        return None, None, None, None, "Multiple IKE algorithms require peer-specific proposal review."
    enc_raw = (getattr(pol, "encryption", None) or (getattr(pol, "encryption_algorithms", ()) or [None])[0] or "").lower()
    hash_raw = (
        getattr(pol, "integrity", None)
        or getattr(pol, "hash_algorithm", None)
        or (getattr(pol, "integrity_algorithms", ()) or [None])[0]
        or (getattr(pol, "hash_algorithms", ()) or [None])[0]
        or ""
    ).lower()
    dh_raw = str(getattr(pol, "dh_group", None) or (getattr(pol, "dh_groups", ()) or [""])[0] or "").lower()
    enc = SUPPORTED_IKE_ENCRYPTION.get(enc_raw)
    integ = SUPPORTED_IKE_INTEGRITY.get(hash_raw)
    dh = SUPPORTED_DH_GROUPS.get(dh_raw)
    if not enc or not integ or not dh:
        return None, None, None, None, f"Unsupported IKEv{ike_version} crypto parameters (enc={enc_raw}, hash={hash_raw}, dh={dh_raw})."
    auth = (getattr(pol, "authentication", None) or "").lower()
    lifetime = getattr(pol, "lifetime_seconds", None)
    return f"{enc}-{integ}", dh, auth, lifetime, None


def _select_ipsec_proposal(entry: Any, ike_version: str) -> tuple[str | None, str | None, str | None]:
    """Return (phase2_proposal_str, pfs_dh_group, error)."""
    if ike_version == "1":
        tsets = list(getattr(entry, "transform_sets", ()) or ())
        if not tsets:
            return None, None, "No IPsec transform-set attached to IKEv1 crypto map entry."
        if len(tsets) != 1:
            return None, None, "Multiple IPsec transform-sets require peer-specific proposal review."
        ts = tsets[0]
        enc_raw = (getattr(ts, "encryption", None) or "").lower()
        auth_raw = (getattr(ts, "authentication", None) or "").lower()
        enc = SUPPORTED_IPSEC_ENCRYPTION.get(enc_raw)
        integ = SUPPORTED_IPSEC_INTEGRITY.get(auth_raw)
        if not enc or not integ:
            return None, None, f"Unsupported IPsec transform-set ({enc_raw}, {auth_raw})."
        return f"{enc}-{integ}", None, None

    props = list(getattr(entry, "ikev2_proposals", ()) or ())
    if not props:
        return None, None, "No IKEv2 IPsec proposal attached to crypto map entry."
    if len(props) != 1:
        return None, None, "Multiple IKEv2 IPsec proposals require peer-specific proposal review."
    prop = props[0]
    if len(getattr(prop, "encryption_algorithms", ()) or ()) != 1 or len(getattr(prop, "integrity_algorithms", ()) or ()) != 1:
        return None, None, "Multiple IPsec algorithms require peer-specific proposal review."
    encs = [SUPPORTED_IPSEC_ENCRYPTION.get(e.lower()) for e in (getattr(prop, "encryption_algorithms", ()) or ())]
    integs = [SUPPORTED_IPSEC_INTEGRITY.get(i.lower()) for i in (getattr(prop, "integrity_algorithms", ()) or ())]
    enc = next((e for e in encs if e), None)
    integ = next((i for i in integs if i), None)
    if not enc or not integ:
        return None, None, "Unsupported IKEv2 IPsec proposal algorithms."
    return f"{enc}-{integ}", None, None


def plan_vpn(
    scoped: ScopedASAConfig,
    derived: Any,
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    services: ServicePlanResult,
    topology: TopologyPlanResult,
    routes: RoutePlanResult,
    options: ASAFGMigrationOptions,
) -> VPNPlanResult:
    """Plan Site-to-Site IPsec VPN (route-based phase1/phase2-interface), routes, and VPN policies."""
    result = VPNPlanResult()
    ctx = scoped.scope.selected_context
    vpn_derived = getattr(derived, "vpn", None)

    # 1. Remote Access / AnyConnect / WebVPN -> always MANUAL_REQUIRED
    for ra in getattr(vpn_derived, "remote_access", ()) or ():
        if ra.source_context != ctx:
            continue
        tg_name = getattr(ra.tunnel_group, "name", "remote_access")
        item_id = stable_id("vpn_ra", ctx, tg_name)
        reason = f"Remote Access / AnyConnect / WebVPN tunnel-group '{tg_name}' requires manual FortiGate SSL-VPN/IPsec client migration."
        item = PlannedItem(
            item_id=item_id,
            family="vpn",
            section="vpn ipsec phase1-interface",
            source_references=(tg_name,),
            source_context=ctx,
            target_name=None,
            target_vdom=options.target_vdom,
            planning_status=PlanningStatus.MANUAL_REQUIRED,
            target_action=TargetAction.NONE,
            validation_status=ValidationStatus.BLOCKED,
            decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
            reasons=(reason,),
        )
        result.items.append(item)
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "ra-vpn", item_id),
                code="UNSUPPORTED_SOURCE_FEATURE",
                severity="blocker",
                source_context=ctx,
                source_reference=tg_name,
                affected_items=(item_id,),
                reason=reason,
                required_action="Configure Remote Access VPN manually on FortiGate.",
            )
        )

    sysopt_permit = _sysopt_permit_vpn_enabled(scoped)
    topologies = [t for t in (getattr(vpn_derived, "topologies", ()) or ()) if t.source_context == ctx]
    seen_remote_spaces: list[tuple[str, AddressSpace, str]] = []  # (tunnel_name, remote_space, item_id)
    has_default_route = any(
        (not r.is_blocked and r.prefix_len == 0 and r.address_family == "ipv4")
        for r in routes.entries
    )
    route_seq = len(routes.entries) + 100
    pol_seq = 5000

    for entry in sorted(
        [t for t in topologies if t.topology_type == "policy-based"],
        key=lambda t: (t.crypto_map or "", t.crypto_map_sequence or 0),
    ):
        cm_name = entry.crypto_map or "cmap"
        cm_seq = entry.crypto_map_sequence or 0
        vpn_label = f"{cm_name}_{cm_seq}"
        p1_item_id = stable_id("vpn_p1", ctx, cm_name, cm_seq)

        # Validate underlay interface
        src_if_obj = entry.interface
        src_if_name = getattr(src_if_obj, "nameif", None) or getattr(src_if_obj, "name", None)
        underlay = topology.bindings_by_nameif.get(src_if_name or "") or topology.bindings_by_hw.get(src_if_name or "")
        if underlay is None:
            reason = f"Crypto map '{vpn_label}' underlay interface '{src_if_name or 'none'}' has no mapped FortiGate interface."
            blk = PlannedItem(
                item_id=p1_item_id,
                family="vpn",
                section="vpn ipsec phase1-interface",
                source_references=(vpn_label,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("MISSING_INTERFACE_MAPPING",),
                reasons=(reason,),
            )
            result.items.append(blk)
            continue

        # Validate static single peer
        peers = tuple(entry.peers or ())
        if len(peers) != 1:
            reason = f"Crypto map '{vpn_label}' has {len(peers)} peer(s); multi-peer failover/dynamic crypto-map requires manual review."
            blk = PlannedItem(
                item_id=p1_item_id,
                family="vpn",
                section="vpn ipsec phase1-interface",
                source_references=(vpn_label,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(blk)
            continue

        peer_ip = str(peers[0])
        try:
            IPv4Address(peer_ip)
        except ValueError:
            reason = f"Crypto map '{vpn_label}' peer '{peer_ip}' is not a valid static IP."
            blk = PlannedItem(
                item_id=p1_item_id,
                family="vpn",
                section="vpn ipsec phase1-interface",
                source_references=(vpn_label,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(blk)
            continue

        # Determine IKE version
        has_ikev2 = bool(entry.ikev2_proposals)
        has_ikev1 = bool(entry.transform_sets)
        if has_ikev1 and has_ikev2:
            reason = f"Crypto map '{vpn_label}' mixes IKEv1 transform-sets and IKEv2 proposals; manual selection required."
            blk = PlannedItem(
                item_id=p1_item_id,
                family="vpn",
                section="vpn ipsec phase1-interface",
                source_references=(vpn_label,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(blk)
            continue
        ike_ver = "2" if has_ikev2 else "1"

        p1_prop, p1_dh, p1_auth, p1_life, p1_err = _select_ike_proposal(scoped, ike_ver)
        p2_prop, _, p2_err = _select_ipsec_proposal(entry, ike_ver)
        if p1_err or p2_err or not p1_prop or not p2_prop or not p1_dh:
            reason = p1_err or p2_err or "Missing IKE/IPsec proposal."
            blk = PlannedItem(
                item_id=p1_item_id,
                family="vpn",
                section="vpn ipsec phase1-interface",
                source_references=(vpn_label,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(blk)
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "vpn-crypto", p1_item_id),
                    code="UNSUPPORTED_SOURCE_FEATURE",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=vpn_label,
                    affected_items=(p1_item_id,),
                    reason=reason,
                    required_action="Map IKE/IPsec crypto parameters manually to supported FortiOS 7.4.6 algorithms.",
                )
            )
            continue

        # Tunnel-group authentication & group-policy check
        tg = next(
            (g for g in (entry.tunnel_groups or ()) if getattr(g, "name", None) == peer_ip or getattr(g, "peer_address", None) == peer_ip),
            (entry.tunnel_groups[0] if entry.tunnel_groups else None),
        )
        is_psk = False
        if tg is not None:
            if ike_ver == "1":
                is_psk = bool(getattr(tg, "ikev1_psk_present", False)) or (p1_auth in {"pre-share", "psk", ""})
            else:
                local_a = (getattr(tg, "ikev2_local_authentication", None) or "").lower()
                remote_a = (getattr(tg, "ikev2_remote_authentication", None) or "").lower()
                is_psk = ("pre-shared-key" in local_a or not local_a) and ("pre-shared-key" in remote_a or not remote_a)
                if ("certificate" in local_a or "certificate" in remote_a or getattr(tg, "trustpoint", None)):
                    is_psk = False
        elif p1_auth in {"pre-share", "psk"}:
            is_psk = True

        if not is_psk:
            reason = f"Site-to-Site VPN '{vpn_label}' uses certificate/unsupported authentication; only PSK Site-to-Site is automated."
            blk = PlannedItem(
                item_id=p1_item_id,
                family="vpn",
                section="vpn ipsec phase1-interface",
                source_references=(vpn_label,),
                source_context=ctx,
                target_name=None,
                target_vdom=options.target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(blk)
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "vpn-auth", p1_item_id),
                    code="UNSUPPORTED_SOURCE_FEATURE",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=vpn_label,
                    affected_items=(p1_item_id,),
                    reason=reason,
                    required_action="Provision certificates and configure certificate-based IPsec manually on FortiGate.",
                )
            )
            continue

        # Check Group Policy & VPN Filter
        gp_name = (getattr(tg, "default_group_policy", None) if tg is not None else None) or "DfltGrpPolicy"
        gp = next((g for g in scoped.group_policies if g.name == gp_name), None) if gp_name else None
        vpn_filter_acl = getattr(gp, "vpn_filter_acl", None) if gp is not None else None

        # Allocate tunnel interface name (max 15 chars!)
        tun_alloc = naming.allocate(
            source_context=ctx,
            source_kind="vpn_tunnel",
            raw_name=f"vpn_{cm_seq}_{peer_ip}",
            object_type="phase1_interface",
        )
        tun_name = tun_alloc.target_name

        # Secret boundary: ASA config never stores raw PSK (or it must not be emitted into CLI)
        p1_settings: list[tuple[str, tuple[str, ...]]] = [
            ("interface", (underlay.target_interface,)),
            ("ike-version", (ike_ver,)),
            ("peertype", ("any",)),
            ("net-device", ("disable",)),
            ("proposal", (p1_prop,)),
            ("dhgrp", (p1_dh,)),
            ("remote-gw", (peer_ip,)),
            ("psksecret", ("<MANUAL_PSK_REQUIRED>",)),
        ]
        if p1_life:
            p1_settings.append(("keylife", (str(p1_life),)))

        # Emit MANUAL_PSK_REQUIRED decision & block deployment readiness
        psk_msg = f"PSK secret for Site-to-Site VPN '{vpn_label}' (peer {peer_ip}) is redacted/missing; raw secrets are never written to CLI."
        result.decisions.append(
            MigrationDecision(
                decision_id=stable_id("dec", "psk", p1_item_id),
                code="MANUAL_PSK_REQUIRED",
                severity="blocker",
                source_context=ctx,
                source_reference=vpn_label,
                affected_items=(p1_item_id,),
                reason=psk_msg,
                required_action="Inject pre-shared key via secure secret store or enter interactively during deployment.",
            )
        )

        p1_item = PlannedItem(
            item_id=p1_item_id,
            family="vpn",
            section="vpn ipsec phase1-interface",
            source_references=(vpn_label,),
            source_context=ctx,
            target_name=tun_name,
            target_vdom=options.target_vdom,
            settings=tuple(p1_settings),
            planning_status=PlanningStatus.SUPPORTED,
            target_action=TargetAction.CREATE,
            validation_status=ValidationStatus.BLOCKED,
            dependencies=(underlay.item_id,),
            decision_codes=("MANUAL_PSK_REQUIRED",),
            reasons=(psk_msg,),
            metadata=(("missing_secret", True), ("peer_ip", peer_ip), ("ike_version", ike_ver)),
        )
        result.items.append(p1_item)

        # Crypto ACL -> Phase 2 selectors (exact pairs, no cross-product expansion)
        crypto_acl_name = entry.crypto_acl if isinstance(entry.crypto_acl, str) else getattr(entry.source_identity, "acl_name", None)
        crypto_aces = sorted(
            [r for r in scoped.access_rules if r.acl_name == crypto_acl_name],
            key=lambda r: (r.source_order or 10**9, r.id),
        )
        if not crypto_aces:
            reason = f"Crypto map '{vpn_label}' references missing or empty crypto ACL '{crypto_acl_name}'."
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "vpn-noacl", p1_item_id),
                    code="UNRESOLVED_REFERENCE",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=vpn_label,
                    affected_items=(p1_item_id,),
                    reason=reason,
                    required_action="Provide complete crypto ACL entries.",
                )
            )
            continue

        selector_blocker = _crypto_acl_blocker(crypto_aces)
        if selector_blocker:
            result.decisions.append(MigrationDecision(
                decision_id=stable_id("dec", "vpn-selector", p1_item_id), code="UNSUPPORTED_SOURCE_FEATURE",
                severity="blocker", source_context=ctx, source_reference=vpn_label, affected_items=(p1_item_id,),
                reason=selector_blocker, required_action="Review the ordered crypto ACL and reproduce its exact selector semantics.",
            ))
            continue
        crypto_aces = [ace for ace in crypto_aces if not getattr(ace, "inactive", False)]

        # Check VPN security posture
        if not sysopt_permit and not vpn_filter_acl:
            sec_reason = (
                f"`no sysopt connection permit-vpn` is configured on ASA without a proven VPN filter for '{vpn_label}'; "
                "effective decrypted VPN access permissions cannot be assumed."
            )
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "vpn-sec", p1_item_id),
                    code="VPN_SECURITY_UNKNOWN",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=vpn_label,
                    affected_items=(p1_item_id,),
                    reason=sec_reason,
                    required_action="Verify explicit interface ACL permissions for decrypted VPN traffic.",
                )
            )

        if vpn_filter_acl:
            filter_aces = [r for r in scoped.access_rules if r.acl_name == vpn_filter_acl]
            if not filter_aces:
                sec_reason = f"Group-policy vpn-filter '{vpn_filter_acl}' for '{vpn_label}' has no parsed rules."
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "vpn-filter", p1_item_id),
                        code="VPN_SECURITY_UNKNOWN",
                        severity="blocker",
                        source_context=ctx,
                        source_reference=vpn_filter_acl,
                        affected_items=(p1_item_id,),
                        reason=sec_reason,
                        required_action="Provide complete vpn-filter ACL rules or verify VPN access scope manually.",
                    )
                )

        # Create phase2-interface selectors & tunnel routes per ACE
        src_pfs = getattr(entry.source_identity, "pfs_group", None)
        pfs_dh = SUPPORTED_DH_GROUPS.get(str(src_pfs).lower()) if src_pfs else None

        for sidx, ace in enumerate(crypto_aces, start=1):
            if (getattr(ace, "action", "") or "").lower() != "permit":
                # Deny ACE in crypto ACL means exclude from encryption -> requires manual split
                continue
            loc_name, loc_dep, loc_sp, _, loc_err = resolve_endpoint_to_target(
                getattr(ace, "source_endpoint", None), objects, naming, source_context=ctx, target_vdom=options.target_vdom
            )
            rem_name, rem_dep, rem_sp, _, rem_err = resolve_endpoint_to_target(
                getattr(ace, "destination_endpoint", None), objects, naming, source_context=ctx, target_vdom=options.target_vdom
            )
            if loc_err or rem_err or loc_sp.is_unknown or rem_sp.is_unknown:
                reason = loc_err or rem_err or "Crypto ACL selector uses unresolvable endpoint."
                p2_blk_id = stable_id("vpn_p2", ctx, tun_name, sidx)
                result.items.append(
                    PlannedItem(
                        item_id=p2_blk_id,
                        family="vpn",
                        section="vpn ipsec phase2-interface",
                        source_references=(f"{vpn_label}:{ace.id}",),
                        source_context=ctx,
                        target_name=None,
                        target_vdom=options.target_vdom,
                        planning_status=PlanningStatus.UNSUPPORTED,
                        target_action=TargetAction.NONE,
                        validation_status=ValidationStatus.BLOCKED,
                        dependencies=(p1_item_id,),
                        decision_codes=("UNRESOLVED_REFERENCE",),
                        reasons=(reason,),
                    )
                )
                continue

            p2_alloc = naming.allocate(
                source_context=ctx,
                source_kind="vpn_p2",
                raw_name=f"{tun_name}_p2_{sidx}",
                object_type="phase2_interface",
            )
            p2_id = stable_id("vpn_p2", ctx, tun_name, sidx)
            p2_settings: list[tuple[str, tuple[str, ...]]] = [
                ("phase1name", (tun_name,)),
                ("proposal", (p2_prop,)),
                ("src-addr-type", ("name",)),
                ("dst-addr-type", ("name",)),
                ("src-name", (loc_name or "all",)),
                ("dst-name", (rem_name or "all",)),
            ]
            if pfs_dh:
                p2_settings.extend((("pfs", ("enable",)), ("dhgrp", (pfs_dh,))))
            else:
                p2_settings.append(("pfs", ("disable",)))

            p2_deps = [p1_item_id]
            if loc_dep:
                p2_deps.append(loc_dep)
            if rem_dep:
                p2_deps.append(rem_dep)

            p2_item = PlannedItem(
                item_id=p2_id,
                family="vpn",
                section="vpn ipsec phase2-interface",
                source_references=(f"{vpn_label}:{ace.id}",),
                source_context=ctx,
                target_name=p2_alloc.target_name,
                target_vdom=options.target_vdom,
                settings=tuple(p2_settings),
                planning_status=PlanningStatus.SUPPORTED,
                target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.VERIFIED,
                dependencies=tuple(p2_deps),
            )
            result.items.append(p2_item)
            result.selector_intents.append(
                VPNSelectorIntent(
                    tunnel_name=tun_name,
                    phase2_name=p2_alloc.target_name,
                    local_space=loc_sp,
                    remote_space=rem_sp,
                    local_target_addr=loc_name,
                    remote_target_addr=rem_name,
                    protocol=None,
                    src_port=None,
                    dst_port=None,
                    dependencies=tuple(p2_deps),
                )
            )

            # Check overlapping remote protected networks across VPN tunnels
            overlap_hit = next(
                (prev_tun for prev_tun, prev_sp, _ in seen_remote_spaces if prev_tun != tun_name and prev_sp.overlaps(rem_sp) is not TriState.FALSE),
                None,
            )
            if overlap_hit:
                leak_msg = f"Remote VPN selector {rem_sp.to_cidrs()} on '{tun_name}' overlaps tunnel '{overlap_hit}'; routing conflict."
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "vpn-overlap", p2_id),
                        code="VPN_ROUTE_LEAKAGE_RISK",
                        severity="blocker",
                        source_context=ctx,
                        source_reference=f"{vpn_label}:{ace.id}",
                        affected_items=(p2_id,),
                        reason=leak_msg,
                        required_action="Disambiguate overlapping remote VPN encryption domains before deployment.",
                    )
                )
            seen_remote_spaces.append((tun_name, rem_sp, p2_id))
            result.vpn_spaces.append((tun_name, rem_sp, vpn_label))
            result.vpn_item_ids_by_space.append((p1_item_id, rem_sp))

            # Tunnel Static Routes for each remote CIDR
            for cidr in rem_sp.to_cidrs():
                from ipaddress import ip_network

                net = ip_network(cidr, strict=False)
                r_id = stable_id("vpn_rt", ctx, tun_name, cidr)
                r_item = PlannedItem(
                    item_id=r_id,
                    family="static_route",
                    section="router static",
                    source_references=(f"vpn:{tun_name}:{cidr}",),
                    source_context=ctx,
                    target_name=str(route_seq),
                    target_vdom=options.target_vdom,
                    settings=(("dst", (str(net.network_address), str(net.netmask))), ("device", (tun_name,))),
                    planning_status=PlanningStatus.SUPPORTED,
                    target_action=TargetAction.CREATE,
                    validation_status=ValidationStatus.VERIFIED,
                    dependencies=(p1_item_id,),
                    source_order=route_seq,
                )
                route_seq += 1
                result.items.append(r_item)

                # Tunnel-down cleartext leakage protection: blackhole fallback when default route exists
                if has_default_route:
                    bh_id = stable_id("vpn_bh", ctx, tun_name, cidr)
                    bh_item = PlannedItem(
                        item_id=bh_id,
                        family="static_route",
                        section="router static",
                        source_references=(f"vpn-blackhole:{tun_name}:{cidr}",),
                        source_context=ctx,
                        target_name=str(route_seq),
                        target_vdom=options.target_vdom,
                        settings=(
                            ("dst", (str(net.network_address), str(net.netmask))),
                            ("blackhole", ("enable",)),
                            ("distance", ("254",)),
                        ),
                        planning_status=PlanningStatus.SUPPORTED,
                        target_action=TargetAction.CREATE,
                        validation_status=ValidationStatus.VERIFIED,
                        dependencies=(p1_item_id,),
                        source_order=route_seq,
                    )
                    route_seq += 1
                    result.items.append(bh_item)
                    result.decisions.append(
                        MigrationDecision(
                            decision_id=stable_id("dec", "vpn-bh", bh_id),
                            code="VPN_ROUTE_LEAKAGE_RISK",
                            severity="info",
                            source_context=ctx,
                            source_reference=cidr,
                            affected_items=(bh_id,),
                            reason=f"Added distance-254 blackhole route for VPN selector {cidr} to prevent cleartext leakage over default route when tunnel is down.",
                            required_action="Confirm blackhole fallback route does not shadow non-VPN local destinations.",
                            resolved=True,
                        )
                    )

            # Scoped VPN Security Policy (never service ALL unless crypto ACL itself is ip/any)
            svc_name, svc_dep, _, svc_err = resolve_acl_service_to_target(
                ace, services, naming, source_context=ctx, target_vdom=options.target_vdom
            )
            # Find proven local interface for local_space
            loc_ifaces = [
                b.target_policy_interface
                for b in topology.bindings_by_nameif.values()
                if b.connected_network and b.connected_network.overlaps(loc_sp) is not TriState.FALSE
            ]
            if not loc_ifaces:
                # Try matching static routes for local_space
                loc_ifaces = [
                    r.target_policy_interface
                    for r in routes.entries
                    if not r.is_blocked and r.target_policy_interface and r.destination.overlaps(loc_sp) is not TriState.FALSE and r.prefix_len > 0
                ]
            loc_ifaces = list(dict.fromkeys(loc_ifaces))

            if sysopt_permit and not vpn_filter_acl and loc_ifaces and svc_name and not svc_err:
                # Emit bidirectional scoped policies strictly matching Crypto ACL selector
                vp_deps = [p1_item_id, p2_id]
                if loc_dep:
                    vp_deps.append(loc_dep)
                if rem_dep:
                    vp_deps.append(rem_dep)
                if svc_dep:
                    vp_deps.append(svc_dep)

                for direction_tag, src_if_list, dst_if_list, s_addr, d_addr in (
                    ("in", (tun_name,), tuple(loc_ifaces), rem_name or "all", loc_name or "all"),
                    ("out", tuple(loc_ifaces), (tun_name,), loc_name or "all", rem_name or "all"),
                ):
                    vp_id = stable_id("vpn_pol", ctx, tun_name, sidx, direction_tag)
                    vp_item = PlannedItem(
                        item_id=vp_id,
                        family="policy",
                        section="firewall policy",
                        source_references=(f"vpn:{vpn_label}:{ace.id}:{direction_tag}",),
                        source_context=ctx,
                        target_name=str(pol_seq),
                        target_vdom=options.target_vdom,
                        settings=(
                            ("name", (f"VPN_{tun_name}_{sidx}_{direction_tag}"[:35],)),
                            ("srcintf", src_if_list),
                            ("dstintf", dst_if_list),
                            ("srcaddr", (s_addr,)),
                            ("dstaddr", (d_addr,)),
                            ("action", ("accept",)),
                            ("schedule", ("always",)),
                            ("service", (svc_name,)),
                        ),
                        planning_status=PlanningStatus.SUPPORTED,
                        target_action=TargetAction.CREATE,
                        validation_status=ValidationStatus.VERIFIED,
                        dependencies=tuple(dict.fromkeys(vp_deps)),
                        source_order=pol_seq,
                    )
                    pol_seq += 1
                    result.items.append(vp_item)
                    result.security_policy_items.append(vp_item)
            else:
                sec_blk_id = stable_id("vpn_pol", ctx, tun_name, sidx, "blocked")
                sec_reason = (
                    svc_err
                    or ("VPN filter or disabled sysopt requires manual VPN policy verification." if (vpn_filter_acl or not sysopt_permit) else "Could not prove local interface for VPN local selector.")
                )
                blk_pol = PlannedItem(
                    item_id=sec_blk_id,
                    family="policy",
                    section="firewall policy",
                    source_references=(f"vpn:{vpn_label}:{ace.id}",),
                    source_context=ctx,
                    target_name=str(pol_seq),
                    target_vdom=options.target_vdom,
                    planning_status=PlanningStatus.MANUAL_REQUIRED,
                    target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.SEMANTIC_BLOCKED,
                    dependencies=(p1_item_id, p2_id),
                    decision_codes=("VPN_SECURITY_UNKNOWN",),
                    reasons=(sec_reason,),
                    source_order=pol_seq,
                )
                pol_seq += 1
                result.items.append(blk_pol)
                result.security_policy_items.append(blk_pol)
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "vpn-pol", sec_blk_id),
                        code="VPN_SECURITY_UNKNOWN",
                        severity="blocker",
                        source_context=ctx,
                        source_reference=f"{vpn_label}:{ace.id}",
                        affected_items=(sec_blk_id,),
                        reason=sec_reason,
                        required_action="Review VPN filter / sysopt / local routing and define explicit FortiGate VPN policies.",
                    )
                )

    return result
