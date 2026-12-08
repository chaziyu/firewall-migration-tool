"""Reference Index over existing FortiGate target configuration."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import ip_network
from typing import Any

from .snapshot import FortiGateTargetSnapshot, canonical_tokens


_INTERFACE_REF_SECTIONS = {
    "system zone": "zone",
    "system virtual-switch": "hardware_switch",
    "system switch-interface": "software_switch",
    "system interface": "interface_parent_or_aggregate",
    "system sdwan": "sdwan",
    "system vdom": "vdom",
    "system vrf": "vrf",
    "system ha": "ha",
    "firewall policy": "policy",
    "firewall central-snat-map": "central_snat",
    "firewall vip": "vip",
    "router static": "static_route",
    "vpn ipsec phase1-interface": "vpn_phase1",
}


@dataclass(frozen=True, slots=True)
class InterfaceUsage:
    interface_name: str
    usages: tuple[tuple[str, str], ...]  # (usage_kind, owner_name)
    configured_ip: tuple[str, str] | None = None
    vdom: str | None = None
    interface_type: str | None = None
    has_non_default_settings: bool = False

    @property
    def is_referenced(self) -> bool:
        return bool(self.usages)

    @property
    def has_ip_configured(self) -> bool:
        return self.configured_ip is not None and self.configured_ip != ("0.0.0.0", "0.0.0.0")


class TargetReferenceIndex:
    """Indexes target object references, interface memberships, and IP subnets."""

    def __init__(self, snapshot: FortiGateTargetSnapshot | None) -> None:
        self.snapshot = snapshot
        self._interface_usages: dict[str, list[tuple[str, str]]] = {}
        self._interface_records: dict[str, Any] = {}
        self._ip_subnets: list[tuple[str, str, Any]] = []  # (vdom, iface_name, ip_network)
        self._public_ips_in_use: dict[str, list[tuple[str, str]]] = {}
        if snapshot is not None:
            self._build(snapshot)

    def _build(self, snapshot: FortiGateTargetSnapshot) -> None:
        for obj in snapshot.objects:
            if obj.section == "system interface" and obj.name:
                self._interface_records[obj.name] = obj
                ip_toks = canonical_tokens("ip", obj.values.get("ip", ("0.0.0.0", "0.0.0.0")))
                if len(ip_toks) == 2 and ip_toks != ("0.0.0.0", "0.0.0.0"):
                    try:
                        net = ip_network(f"{ip_toks[0]}/{ip_toks[1]}", strict=False)
                        self._ip_subnets.append((obj.vdom, obj.name, net))
                    except ValueError:
                        pass
                parent = obj.values.get("interface")
                if parent:
                    for p in canonical_tokens("interface", parent):
                        self._interface_usages.setdefault(p, []).append(("vlan_parent", obj.name))
                members = obj.values.get("member")
                if members:
                    for m in canonical_tokens("member", members):
                        self._interface_usages.setdefault(m, []).append(("aggregate_member", obj.name))
                # Explicit management/vrf/ha/vdom attributes on interface itself
                if obj.values.get("vrf") not in {None, "0", 0}:
                    self._interface_usages.setdefault(obj.name, []).append(("vrf", str(obj.values.get("vrf"))))
                if obj.values.get("allowaccess"):
                    self._interface_usages.setdefault(obj.name, []).append(("management_access", str(obj.values.get("allowaccess"))))

            # General section scanning for interface references
            usage_kind = _INTERFACE_REF_SECTIONS.get(obj.section)
            if usage_kind and obj.section != "system interface":
                owner = f"{obj.section}:{obj.name or 'unnamed'}"
                for k, v in obj.values.items():
                    if k in {"interface", "srcintf", "dstintf", "extintf", "device", "member", "hbdev", "monitor", "ha-mgmt-interface"}:
                        for tok in canonical_tokens(k, v):
                            self._interface_usages.setdefault(tok, []).append((usage_kind, owner))

            if obj.section == "system ha":
                for k in ("hbdev", "monitor", "ha-mgmt-interface"):
                    if k in obj.values:
                        for tok in canonical_tokens(k, obj.values[k]):
                            self._interface_usages.setdefault(tok, []).append(("ha", "system ha"))

            if obj.section == "firewall vip" and obj.name:
                for tok in canonical_tokens("extip", obj.values.get("extip", ())):
                    self._public_ips_in_use.setdefault(tok, []).append(("vip", obj.name))
            if obj.section == "firewall ippool" and obj.name:
                for k in ("startip", "endip"):
                    for tok in canonical_tokens(k, obj.values.get(k, ())):
                        self._public_ips_in_use.setdefault(tok, []).append(("ippool", obj.name))

    def interface_usage(self, target_interface: str) -> InterfaceUsage:
        rec = self._interface_records.get(target_interface)
        usages = tuple(sorted(set(self._interface_usages.get(target_interface, ()))))
        if rec is None:
            return InterfaceUsage(target_interface, usages)
        ip_toks = canonical_tokens("ip", rec.values.get("ip", ("0.0.0.0", "0.0.0.0")))
        ip_pair = (ip_toks[0], ip_toks[1]) if len(ip_toks) == 2 else None
        extra_keys = set(rec.values) - {"ip", "type", "vdom", "status", "name", "uuid"}
        return InterfaceUsage(
            interface_name=target_interface,
            usages=usages,
            configured_ip=ip_pair,
            vdom=rec.vdom,
            interface_type=rec.values.get("type"),
            has_non_default_settings=bool(extra_keys),
        )

    def subnet_overlaps(self, vdom: str, cidr: str, *, exclude_iface: str | None = None) -> list[tuple[str, str]]:
        try:
            cand = ip_network(cidr, strict=False)
        except ValueError:
            return []
        hits = []
        for net_vdom, iface_name, existing in self._ip_subnets:
            if net_vdom != vdom or iface_name == exclude_iface:
                continue
            if cand.version == existing.version and cand.overlaps(existing):
                hits.append((iface_name, str(existing)))
        return hits

    def public_ip_owners(self, ip_str: str) -> tuple[tuple[str, str], ...]:
        return tuple(self._public_ips_in_use.get(ip_str, ()))
