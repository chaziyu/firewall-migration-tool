"""Conservative, offline FortiGate site-to-site candidate planning."""

from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at
from collections import defaultdict
from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
from ipaddress import ip_address, ip_interface, ip_network, summarize_address_range
from itertools import product
import json
import re

from fwmigrate.vendors.fortigate.transform.effective_values import FGEffectiveValue, resolve_vpn_field

from ..models import (
    MigrationIssue, MigrationSourceRef, PANMigrationStatus, PlannedIKECryptoProfile,
    PlannedIKEGateway, PlannedInterface, PlannedIPsecCryptoProfile, PlannedIPsecTunnel, PlannedVPNProxyID,
)
from ..target.profile import VPN_IKE_GROUPS, VPN_LEGACY_GROUPS, VPN_LEGACY_CIPHERS, vpn_lifetime_unit
from .addresses import normalize_address_subnet


@dataclass(frozen=True, slots=True)
class VPNPlanningResult:
    ike_crypto_profiles: tuple = ()
    ipsec_crypto_profiles: tuple = ()
    ike_gateways: tuple = ()
    ipsec_tunnels: tuple = ()
    issues: tuple = ()


class VPNBlocked(ValueError):
    def __init__(self, code, field):
        self.code = code
        self.field = field
        super().__init__(f"{code}: {field}")


def _ref(kind, item):
    return MigrationSourceRef(item.vdom or "root", kind, item.name)


def _name(prefix, *identity):
    digest = sha256(json.dumps(identity, sort_keys=True, default=str).encode()).hexdigest()[:20]
    return f"{prefix}-{digest}"


@dataclass(slots=True)
class VPNFieldEvidence:
    version: str | None
    assumptions: dict
    native_backup: bool = False
    backup_defaults: dict = field(default_factory=dict)
    snapshot_records: frozenset = frozenset()


def _field(item, kind, field, evidence):
    value = resolve_vpn_field(item, kind, field, evidence.version)
    if value is None:
        # A version header alone is insufficient. Source extraction recognizes
        # scoped native backup snapshots; partial input stays provisional.
        value = resolve_vpn_field(item, kind, field, evidence.version, complete_source=True)
        if value is not None:
            identity = (item.vdom or "root", kind, item.name)
            recognized = evidence.native_backup or identity in evidence.snapshot_records
            destination = evidence.backup_defaults if recognized else evidence.assumptions
            destination[(item.vdom or "root", kind, item.name, field)] = value
    if (value is None and kind == "ipsec_phase1" and field == "local_gw"
            and evidence.version == "7.2.13" and item.local_gw is None
            and not {"local_gw", "local-gw"} & item.explicit_fields
            and not any(key.replace("-", "_") in {"unparsed_local_gw", "unsupported_append_local_gw", "local_gw"}
                        for key in item.raw_extra)):
        # No exact release-specific default was independently established for
        # 7.2.13 here. Propose automatic selection only in the held candidate.
        value = FGEffectiveValue(item.vdom or "root", kind, item.name, field,
                                 "0.0.0.0", evidence.version, "", "PROVISIONAL_ENDPOINT")
        evidence.assumptions[(item.vdom or "root", kind, item.name, field)] = value
    if value is None:
        raise VPNBlocked("VPN_SOURCE_DEFAULT_UNVERIFIED", field)
    return value.value


def _expect(item, kind, field, allowed, version):
    value = _field(item, kind, field, version)
    if value not in allowed:
        raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", field)
    return value


def _check_extra(item, known):
    for key in item.raw_extra:
        if key.replace("-", "_") not in known:
            raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", key)


_P1_REVIEW = frozenset({
    "mode_cfg", "eap", "eap_identity", "xauthtype", "authusrgrp", "ipv4_start_ip",
    "ipv4_end_ip", "ipv4_split_include", "ipv4_split_exclude", "dns_mode", "npu_offload",
    "peertype", "net_device", "transport", "wizard_type", "save_password", "client_auto_negotiate", "client_keep_alive",
})
_CIPHERS = {"aes128": "aes-128-cbc", "aes192": "aes-192-cbc", "aes256": "aes-256-cbc", "3des": "3des"}
_HASHES = {"sha256", "sha384", "sha512", "sha1"}
_GROUPS = frozenset(int(group.removeprefix("group")) for group in VPN_IKE_GROUPS)


def _crypto(proposals, *, protocol):
    """Preserve ordered CBC transforms without introducing combinations."""
    if not proposals:
        raise VPNBlocked("VPN_SOURCE_DEFAULT_UNVERIFIED", f"{protocol} proposal")
    # ESP GCM is AEAD; PAN-OS 11.1 uses authentication none. Mixed
    # CBC/GCM lists and IKE GCM (PRF/DH constraints) remain unsupported.
    aead = {"aes128gcm": "aes-128-gcm", "aes256gcm": "aes-256-gcm"}
    if protocol == "esp" and all(p in aead for p in proposals):
        return tuple(dict.fromkeys(aead[p] for p in proposals)), ("none",)
    transforms = []
    for proposal in proposals:
        cipher, separator, digest = proposal.partition("-")
        if not separator or cipher not in _CIPHERS or digest not in _HASHES:
            raise VPNBlocked("VPN_CRYPTO_PROPOSAL_NOT_EQUIVALENT",
                             f"{protocol} proposals: " + ", ".join(proposals))
        pair = (_CIPHERS[cipher], digest)
        if pair not in transforms:
            transforms.append(pair)
    ciphers = tuple(dict.fromkeys(cipher for cipher, _ in transforms))
    hashes = tuple(dict.fromkeys(digest for _, digest in transforms))
    if set(product(ciphers, hashes)) != set(transforms):
        raise VPNBlocked("VPN_CRYPTO_PROPOSAL_NOT_EQUIVALENT", f"{protocol} proposal combinations: " + ", ".join(proposals))
    # Ordering between two independently varying lists is unverified.
    if len(ciphers) > 1 and len(hashes) > 1:
        raise VPNBlocked("VPN_CRYPTO_ORDER_NOT_EQUIVALENT", f"{protocol} proposal")
    return ciphers, hashes


def _group(groups, *, pfs=True):
    if not pfs:
        return "no-pfs"
    if not groups or len(set(groups)) != 1 or groups[0] not in _GROUPS:
        raise VPNBlocked("VPN_CRYPTO_PROPOSAL_NOT_EQUIVALENT", "dhgrp")
    return f"group{groups[0]}"


def _ike_groups(groups):
    if not groups or any(group not in _GROUPS for group in groups):
        raise VPNBlocked("VPN_CRYPTO_PROPOSAL_NOT_EQUIVALENT", "ike dhgrp: " + ", ".join(map(str, groups or ())) if groups else "ike dhgrp missing")
    return tuple(dict.fromkeys(f"group{group}" for group in groups))


def _network(value):
    network = normalize_address_subnet(value)
    if network is None:
        raise VPNBlocked("VPN_SELECTOR_TYPE_UNSUPPORTED", "subnet")
    return network


def _selector_index(source):
    index = defaultdict(list)
    for kind, records in (("address", source.objects.addresses), ("group", source.objects.address_groups)):
        for item in records:
            index[(item.vdom or "root", item.name)].append((kind, item))
    return index


def _range_networks(start, end):
    try:
        first, last = ip_address(start), ip_address(end)
        if first.version != 4 or last.version != 4 or first > last:
            raise ValueError
        return tuple(str(network) for network in summarize_address_range(first, last))
    except (ValueError, TypeError):
        raise VPNBlocked("VPN_SELECTOR_TYPE_UNSUPPORTED", "invalid IPv4 range") from None


def _named_networks(index, vdom, name, ancestors=()):
    key = (vdom, name)
    records = index.get(key, ())
    if len(records) != 1 or key in ancestors or len(ancestors) >= 32:
        raise VPNBlocked("VPN_SELECTOR_TYPE_UNSUPPORTED", "missing, ambiguous or cyclic named selector")
    kind, item = records[0]
    if item.address_family != "ipv4" or set(item.raw_extra) - {"uuid"}:
        raise VPNBlocked("VPN_SELECTOR_TYPE_UNSUPPORTED", "unsupported named selector semantics")
    if kind == "address":
        if any((item.interface, item.associated_interface, item.fqdn, item.wildcard,
                item.wildcard_fqdn, item.macaddr, item.country, item.sub_type,
                item.obj_tag, item.obj_type, item.tag_type, item.ip6)):
            raise VPNBlocked("VPN_SELECTOR_TYPE_UNSUPPORTED", "non-static named selector")
        if item.type in (None, "ipmask") and item.subnet and not (item.start_ip or item.end_ip):
            return (_network(item.subnet),)
        if item.type == "iprange" and not item.subnet:
            return _range_networks(item.start_ip, item.end_ip)
        raise VPNBlocked("VPN_SELECTOR_TYPE_UNSUPPORTED", "unsupported named address type")
    if (item.type not in (None, "default") or item.category not in (None, "default")
            or item.exclude not in (None, "disable") or item.exclude_members or not item.members):
        raise VPNBlocked("VPN_SELECTOR_TYPE_UNSUPPORTED", "unsupported named group semantics")
    networks = {}
    for member in item.members:
        for network in _named_networks(index, vdom, member, (*ancestors, key)):
            networks[network] = None
            if len(networks) > 256:
                raise VPNBlocked("VPN_SELECTOR_LIMIT_EXCEEDED", "named selector expansion")
    return tuple(networks)


def _selector_networks(child, side, evidence, index):
    kind = "ipsec_phase2"
    selector_type = _field(child, kind, f"{side}_addr_type", evidence)
    if selector_type == "subnet":
        return (_network(_field(child, kind, f"{side}_subnet", evidence)),)
    if selector_type == "ip":
        # FortiOS uses start-ip for a single IPv4 proxy ID.
        value = _field(child, kind, f"{side}_start_ip", evidence)
        try:
            host = ip_address(value)
            if host.version != 4 or host.is_unspecified:
                raise ValueError
            return (f"{host}/32",)
        except (ValueError, TypeError):
            raise VPNBlocked("VPN_SELECTOR_TYPE_UNSUPPORTED", f"invalid {side} single IP") from None
    if selector_type == "range":
        return _range_networks(_field(child, kind, f"{side}_start_ip", evidence),
                               _field(child, kind, f"{side}_end_ip", evidence))
    if selector_type == "name":
        name = _field(child, kind, f"{side}_name", evidence)
        return _named_networks(index, child.vdom or "root", name)
    raise VPNBlocked("VPN_SELECTOR_TYPE_UNSUPPORTED", f"{side}_addr_type: {selector_type}")


def _selector(child, version, index):
    kind = "ipsec_phase2"
    _check_extra(child, {"keepalive"})
    if child.auth is not None:
        raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", "ESP authentication override")
    _expect(child, kind, "encapsulation", {"tunnel-mode"}, version)
    _expect(child, kind, "auto_negotiate", {"disable", "enable"}, version)
    _expect(child, kind, "keepalive", {"disable", "enable"}, version)
    _expect(child, kind, "add_route", {"disable", "phase1"}, version)
    _expect(child, kind, "keylife_type", {"seconds"}, version)
    pfs = _expect(child, kind, "pfs", {"enable", "disable"}, version) == "enable"
    group = _group(_field(child, kind, "dhgrp", version) if pfs else (), pfs=pfs)
    lifetime = _field(child, kind, "keylifeseconds", version)
    if vpn_lifetime_unit(lifetime) is None:
        raise VPNBlocked("VPN_LIFETIME_NOT_EQUIVALENT", "keylifeseconds")
    cipher, digest = _crypto(_field(child, kind, "proposal", version), protocol="esp")
    replay = _expect(child, kind, "replay", {"enable", "disable"}, version) == "enable"
    protocol = _field(child, kind, "protocol", version)
    local_port = _field(child, kind, "src_port", version)
    remote_port = _field(child, kind, "dst_port", version)
    if protocol not in (0, 6, 17) or not all(0 <= p <= 65535 for p in (local_port, remote_port)):
        raise VPNBlocked("VPN_SELECTOR_TYPE_UNSUPPORTED", "protocol or ports")
    if protocol == 0 and (local_port or remote_port):
        raise VPNBlocked("VPN_SELECTOR_TYPE_UNSUPPORTED", "ports")
    local = _selector_networks(child, "src", version, index)
    remote = _selector_networks(child, "dst", version, index)
    if len(local) * len(remote) > 256:
        raise VPNBlocked("VPN_SELECTOR_LIMIT_EXCEEDED", "expanded Phase 2 selectors")
    return (cipher, digest, group, lifetime, replay), tuple(
        (src, dst, protocol, local_port, remote_port) for src, dst in product(local, remote))


def _classify_parent(parent, version):
    kind = "ipsec_phase1"
    _check_extra(parent, _P1_REVIEW)
    if parent.type == "dynamic":
        raise VPNBlocked("VPN_TYPE_OUT_OF_SCOPE", "dynamic peer requires separate design")
    _expect(parent, kind, "type", {"static"}, version)
    _expect(parent, kind, "ip_version", {"4"}, version)
    for field_name in ("mode_cfg", "eap", "xauthtype", "ppk", "network_overlay", "passive_mode", "add_route"):
        _expect(parent, kind, field_name, {"disable"}, version)
    _expect(parent, kind, "dpd", {"disable", "on-demand", "on-idle"}, version)
    _expect(parent, kind, "transport", {"udp"}, version)
    _expect(parent, kind, "rekey", {"enable"}, version)
    _expect(parent, kind, "authmethod", {"psk"}, version)
    for field_name in ("auto_discovery_sender", "auto_discovery_receiver", "auto_discovery_forwarder"):
        if getattr(parent, field_name, None) not in (None, "disable"):
            raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", field_name)
    if parent.auth is not None:
        raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", "authentication override")
    if parent.net_device not in (None, "disable", "enable"):
        raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", "net-device")
    # XAuth is already required to be disabled above. Only accept a known
    # disabled client-password-saving setting; enabled remains out of scope.
    if any(value != "disable" for key, value in parent.raw_extra.items()
           if key.replace("-", "_") == "save_password"):
        raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", "save-password")
    if any(value != "disable" for key, value in parent.raw_extra.items()
           if key.replace("-", "_") == "client_auto_negotiate"):
        raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", "client-auto-negotiate")
    if any(value != "disable" for key, value in parent.raw_extra.items()
           if key.replace("-", "_") == "client_keep_alive"):
        raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", "client-keep-alive")
    if parent.authmethod_remote not in (None, "psk") or parent.ppk_secret_configured:
        raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", "authentication")
    if (parent.localid or parent.peerid or parent.localid_type not in (None, "auto", "address")
            or parent.peertype != "any"):
        raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", "identity")


def _gateway_source(parent, version):
    _classify_parent(parent, version)
    kind = "ipsec_phase1"
    ike = _expect(parent, kind, "ike_version", {"1", "2"}, version)
    mode = _expect(parent, kind, "mode", {"main", "aggressive"}, version) if ike == "1" else None
    nat = _expect(parent, kind, "nattraversal", {"enable", "disable"}, version) == "enable"
    fragmentation = _expect(parent, kind, "fragmentation", {"enable", "disable"}, version) == "enable"
    cipher, digest = _crypto(_field(parent, kind, "proposal", version), protocol="ike")
    group = _ike_groups(_field(parent, kind, "dhgrp", version))
    lifetime = _field(parent, kind, "keylife", version)
    if vpn_lifetime_unit(lifetime) is None:
        raise VPNBlocked("VPN_LIFETIME_NOT_EQUIVALENT", "keylife")
    try:
        peer = ip_address(parent.remote_gw) if parent.remote_gw else None
        if parent.remotegw_ddns:
            if peer and not peer.is_unspecified:
                raise ValueError
            fqdn = parent.remotegw_ddns
            if not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z0-9-]+", fqdn):
                raise ValueError
            peer_type, peer_address = "fqdn", fqdn
        elif peer and peer.version == 4 and not peer.is_unspecified:
            peer_type, peer_address = "ip", str(peer)
        else:
            raise ValueError
    except ValueError:
        raise VPNBlocked("VPN_PEER_UNRESOLVED", "remote gateway") from None
    if parent.remote_gw6 or parent.local_gw6:
        raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", "IPv6 outer endpoint")
    local = _field(parent, kind, "local_gw", version)
    try:
        address = ip_address(local)
        if address.version != 4:
            raise ValueError
        local = None if address.is_unspecified else str(address)
    except ValueError:
        raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", "local-gw") from None
    return (ike, mode, local, peer_type, peer_address, nat, fragmentation,
            cipher, digest, group, lifetime)


def _gateway(parent, options, version):
    ike, mode, local, peer_type, peer, nat, frag, cipher, digest, group, life = _gateway_source(parent, version)
    vdom = parent.vdom or "root"
    interface = getattr(options.interfaces.get(vdom, {}).get(parent.interface), "target_interface", None)
    if not interface or not re.fullmatch(r"(?:ethernet[0-9]+/[0-9]+(?:\.[0-9]+)?|ae[0-9]+(?:\.[0-9]+)?)", interface):
        raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", "interface")
    return ike, mode, interface, local, peer_type, peer, nat, frag, cipher, digest, group, life


def _phase2_groups(resolved, refs):
    """Partition distinct child SAs; never split alternative proposals of one SA."""
    grouped = {}
    for (crypto, selectors), ref in zip(resolved, refs):
        rows = grouped.setdefault(crypto, {})
        for selector in selectors:
            rows.setdefault(selector, []).append(ref)
    if sum(len(rows) for rows in grouped.values()) > 256:
        raise VPNBlocked("VPN_SELECTOR_LIMIT_EXCEEDED", "expanded Phase 2 selectors")
    groups = sorted(grouped.items(), key=lambda row: row[0])
    if len(groups) > 1:
        # Different target tunnel units are selected by destination routing,
        # not the local side or protocol of a proxy ID. Do not propose a split
        # if the remote networks of different crypto groups intersect.
        previous = []
        for _, rows in groups:
            remote = {ip_network(selector[1]) for selector in rows}
            if any(a.overlaps(b) for a in remote for b in previous):
                raise VPNBlocked("VPN_PHASE2_CRYPTO_CONFLICT",
                                 "different Phase 2 crypto groups have overlapping remote networks; routing split is ambiguous")
            previous.extend(remote)
    return groups


def vpn_mapping_requirements(source, derived):
    """Return mapping identities only for source candidates passing shared checks."""
    version = VPNFieldEvidence(getattr(getattr(derived, "topology", None), "fortios_version", None), {})
    parents, children = defaultdict(list), defaultdict(list)
    for item in source.vpn.ipsec_phase1:
        parents[(item.vdom or "root", item.name)].append(item)
    for item in source.vpn.ipsec_phase2:
        children[(item.vdom or "root", item.phase1name)].append(item)
    selector_index = _selector_index(source)
    result = []
    for key, rows in sorted(parents.items()):
        kids = children.get(key, ())
        if len(rows) != 1 or not kids or len(kids) > 256 or len({c.name for c in kids}) != len(kids):
            continue
        parent = rows[0]
        try:
            _gateway_source(parent, version)
            addresses = _tunnel_addresses(source, parent)
            resolved = [_selector(child, version, selector_index) for child in kids]
            groups = _phase2_groups(resolved, tuple(_ref("ipsec_phase2", child) for child in kids))
            if len(groups) > 1 and addresses:
                continue
        except VPNBlocked:
            continue
        if parent.interface:
            result.append((key[0], key[1], parent.interface))
    return tuple(result)


def _selector_conflicts(children, parents, version, index, *, cross_tunnel=True):
    """Separate SA ambiguity inside one tunnel from routing overlap across tunnels.

    Exact duplicates in one tunnel can be coalesced with their source references.
    Different gateways have independent security associations. Their overlapping
    selectors are evidence for routing review, never proof of an invalid SA.
    """
    conflicts, routing_review = set(), set()
    by_vdom = defaultdict(list)

    def overlaps(row, other):
        local, remote, protocol, sport, dport, key, selector = row
        other_local, other_remote, other_protocol, other_sport, other_dport, other_key, other_selector = other
        return (local.overlaps(other_local) and remote.overlaps(other_remote)
                and (not protocol or not other_protocol or protocol == other_protocol)
                and (not sport or not other_sport or sport == other_sport)
                and (not dport or not other_dport or dport == other_dport))

    for key, rows in children.items():
        if key not in parents:
            continue
        if len(rows) > 256:
            conflicts.add(key)
            continue
        parsed = []
        for child in rows:
            try:
                _, selectors = _selector(child, version, index)
            except VPNBlocked:
                continue
            for selector in selectors:
                local, remote, protocol, sport, dport = selector
                parsed.append((ip_network(local), ip_network(remote), protocol, sport, dport, key, selector))
            if len(parsed) > 4096:
                break
        if len(parsed) > 4096:
            conflicts.add(key)
            routing_review.add(key)
            continue
        for index, row in enumerate(parsed):
            if any(row[6] != other[6] and overlaps(row, other) for other in parsed[:index]):
                conflicts.add(key)
                break
        if cross_tunnel:
            by_vdom[key[0]].extend(parsed)

    for rows in by_vdom.values():
        if len(rows) > 4096:
            # Bounded diagnostic analysis. The forwarding hold still applies.
            routing_review.update(row[5] for row in rows)
            continue
        active = []
        for row in sorted(rows, key=lambda r: int(r[0].network_address)):
            active = [other for other in active if int(other[0].broadcast_address) >= int(row[0].network_address)]
            for other in active:
                if row[5] != other[5] and overlaps(row, other):
                    routing_review.update((row[5], other[5]))
            active.append(row)
    return conflicts, routing_review


def _tunnel_addresses(source, parent):
    """Validate the linked tunnel and preserve unresolved addressing in held candidates."""
    rows = [i for i in source.network.interfaces if (i.vdom or "root", i.name) == (parent.vdom or "root", parent.name)]
    if not rows and parent.interface and parent.interface != parent.name:
        # Phase 1 defines the route-based tunnel identity. No interface IP or
        # source attributes may be inferred from its absence.
        return ()
    if len(rows) != 1:
        raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", "source tunnel interface")
    item = rows[0]
    unsupported = []
    if (item.type or "").casefold() != "tunnel":
        unsupported.append("type")
    if item.interface not in (None, parent.interface):
        unsupported.append("interface (parent mismatch)")
    if item.secondary_ips:
        unsupported.append("secondary-ip")
    if item.ipv6:
        unsupported.append("ipv6")
    if item.members:
        unsupported.append("member")
    if item.vrf not in (None, 0):
        unsupported.append("vrf")
    if item.mode not in (None, "static"):
        unsupported.append("mode")
    if item.status not in (None, "up", "enable"):
        unsupported.append("status")
    # The source extractor deliberately duplicates typed review fields in raw_extra.
    # Consume only the exact typed evidence that this held candidate handles.
    handled = {"snmp-index", "monitor-bandwidth"}
    if item.remote_ip and item.raw_extra.get("remote-ip") == item.remote_ip:
        handled.add("remote-ip")
    unsupported.extend(sorted(set(item.raw_extra) - handled))
    if unsupported:
        raise VPNBlocked("VPN_UNSUPPORTED_SEMANTIC", "source tunnel interface: " + ", ".join(unsupported))

    def address(value, field):
        try:
            parts = value.split()
            if len(parts) == 1 and "/" not in parts[0]:
                raise ValueError
            parsed = ip_interface("/".join(parts))
            if parsed.version != 4:
                raise ValueError
            return parsed
        except (AttributeError, ValueError):
            raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", field) from None

    # Remote addressing and management access remain evidence/manual completion,
    # not generated forwarding or a claim of equivalent target semantics.
    if item.remote_ip:
        address(item.remote_ip, "source tunnel remote-ip")
    if item.ip is None and "ip" not in item.explicit_fields and "unparsed_ip" not in item.raw_extra:
        return ()
    local = address(item.ip, "source tunnel ip")
    return () if local.ip.is_unspecified else (str(local),)


def _tunnel_completion_actions(source, parent):
    item = next((i for i in source.network.interfaces
                 if (i.vdom or "root", i.name) == (parent.vdom or "root", parent.name)), None)
    if item is None:
        return ("Source tunnel interface record missing; verify its addressing, zone and routing before enabling forwarding",)
    actions = []
    if item.ip is None:
        actions.append("Source tunnel IP omitted; verify numbered or unnumbered addressing before enabling forwarding")
    if item.remote_ip:
        actions.append("Source remote-ip " + item.remote_ip + "; verify equivalent peer addressing and routes on target")
    if item.allowaccess:
        actions.append("Source allowaccess " + ", ".join(item.allowaccess) + "; explicitly review target management access")
    return tuple(actions)


def plan_site_to_site_vpn(source, derived, options, *, topology_context=()):
    """Produce non-secret candidates. Credential-dependent forwarding stays held."""
    version = VPNFieldEvidence(getattr(getattr(derived, "topology", None), "fortios_version", None), {})
    parents, children = defaultdict(list), defaultdict(list)
    for item in source.vpn.ipsec_phase1:
        parents[(item.vdom or "root", item.name)].append(item)
    for item in source.vpn.ipsec_phase2:
        children[(item.vdom or "root", item.phase1name)].append(item)
    child_counts = defaultdict(int)
    for rows in children.values():
        for child in rows:
            child_counts[(child.vdom or "root", child.name)] += 1
    tunnel_targets = defaultdict(list)
    for vdom, mappings in options.interfaces.items():
        for name, mapping in mappings.items():
            target = getattr(mapping, "target_interface", None)
            if target:
                tunnel_targets[target].append((vdom, name))
    reserved_units = set(tunnel_targets) | {item.target_name for item in topology_context if item.target_name}
    free_units = iter(f"tunnel.{n}" for n in range(1, 10000) if f"tunnel.{n}" not in reserved_units)
    gateway_targets = defaultdict(list)
    for key, rows in parents.items():
        if len(rows) != 1:
            continue
        try:
            ike, _, interface, local, peer_type, peer, *_ = _gateway(rows[0], options, version)
        except VPNBlocked:
            continue
        gateway_targets[(interface, local, peer_type, peer.casefold(), ike)].append(key)
    duplicate_gateways = {key for keys in gateway_targets.values() if len(keys) > 1 for key in keys}
    selector_index = _selector_index(source)
    conflicts, routing_review = _selector_conflicts(children, parents, version, selector_index)
    issues, ike_profiles, esp_profiles, gateways, tunnels = [], {}, {}, [], []

    def issue(code, field, ref, status=PANMigrationStatus.UNSUPPORTED):
        issues.append(MigrationIssue(code, field, status, ref))

    snapshot_records = frozenset(getattr(derived, "vpn_snapshot_records", ()))
    for key, rows in sorted(parents.items()):
        vdom, name = key
        kids = children.get(key, ())
        refs = tuple(_ref("ipsec_phase2", child) for child in kids)
        parent_ref = _ref("ipsec_phase1", rows[0])
        try:
            if len(rows) != 1 or any(child_counts[(vdom, child.name)] != 1 for child in kids):
                raise VPNBlocked("VPN_SOURCE_AMBIGUOUS", "duplicate VPN identity")
            if key in duplicate_gateways:
                raise VPNBlocked("VPN_SOURCE_AMBIGUOUS", "duplicate target gateway tuple")
            if not kids:
                raise VPNBlocked("VPN_ORPHAN_PHASE2", "missing Phase 2")
            if len(kids) > 256:
                raise VPNBlocked("VPN_SELECTOR_LIMIT_EXCEEDED", "Phase 2 selectors")
            parent = rows[0]
            evidence = VPNFieldEvidence(
                version.version, {}, native_backup=vdom in getattr(derived, "native_backup_vdoms", ()),
                snapshot_records=snapshot_records,
            )
            addresses = _tunnel_addresses(source, parent)
            g = _gateway(parent, options, evidence)
            ike, mode, interface, local, peer_type, peer, nat, frag, cipher, digest, group, life = g
            egress = [i for i in topology_context if i.target_name == interface
                      and i.status is PANMigrationStatus.SUPPORTED and (i.source_vdom or "root") == vdom]
            if len(egress) != 1 or not egress[0].ipv4_addresses:
                raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", "mapped egress interface")
            endpoint_actions = ()
            source_if = [i for i in source.network.interfaces if (i.vdom or "root", i.name) == (vdom, parent.interface)]
            if len(source_if) != 1:
                raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", "source egress interface ownership")
            try:
                primary = ip_interface("/".join(source_if[0].ip.split())).ip
                source_addresses = {primary}
                if source_if[0].raw_extra.get("secondary-IP") == "enable":
                    source_addresses.update(ip_interface("/".join(s.ip.split())).ip for s in source_if[0].secondary_ips)
            except (AttributeError, ValueError):
                raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", "source local-gw ownership") from None
            target_addresses = {ip_interface(address).ip for address in egress[0].ipv4_addresses}
            if local is None and len(target_addresses) != 1:
                if primary.is_unspecified or primary not in target_addresses:
                    raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", "ambiguous local address selection")
                local = str(primary)
                endpoint_actions = (f"Provisional primary-interface endpoint {local}; verify automatic local address selection before enabling VPN",)
            if local and (ip_address(local) not in source_addresses or ip_address(local) not in target_addresses):
                raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", "local-gw ownership")
            resolved = [_selector(child, evidence, selector_index) for child in kids]
            groups = _phase2_groups(resolved, refs)
            if len(groups) > 1 and addresses:
                raise VPNBlocked("VPN_PHASE2_CRYPTO_CONFLICT", "numbered source tunnel requires explicit split addressing")
            tunnel_if = getattr(options.interfaces.get(vdom, {}).get(name), "target_interface", None)
            if not tunnel_if or not re.fullmatch(r"tunnel\.[1-9][0-9]{0,3}", tunnel_if):
                raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", "target tunnel interface mapping")
            if len(tunnel_targets[tunnel_if]) != 1:
                raise VPNBlocked("VPN_SOURCE_AMBIGUOUS", "target tunnel interface allocation")
            vsys = getattr(options.vdoms.get(vdom), "vsys", None)
            if not vsys or not getattr(options.vdoms.get(vdom), "virtual_router", None):
                raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", "target routing ownership")
            dpd = _field(parent, "ipsec_phase1", "dpd", evidence)
            units = [tunnel_if]
            for _ in groups[1:]:
                unit = next(free_units, None)
                if unit is None:
                    raise VPNBlocked("VPN_LOCAL_ENDPOINT_UNRESOLVED", "no remaining provisional target tunnel units")
                units.append(unit)
            legacy = sorted((set(group) | {crypto[2] for crypto, _ in groups}) & VPN_LEGACY_GROUPS)
            legacy_ciphers = sorted((set(cipher) | {c for crypto, _ in groups for c in crypto[0]}) & VPN_LEGACY_CIPHERS)
            overlap_actions = ("Cross-tunnel selector overlap or bounded overlap review required; verify route preference, redundancy and peer ownership before enabling forwarding",) if key in routing_review else ()
            if key in conflicts:
                overlap_actions += ("Within-tunnel selector overlap: verify independent child-SA negotiation and peer selector matching before enabling; original distinct selectors preserved",)
            if any(len(expanded) > 1 or child.src_addr_type in {"name", "range"}
                   or child.dst_addr_type in {"name", "range"}
                   for child, (_, expanded) in zip(kids, resolved)):
                overlap_actions += ("Named or range selectors expanded into exact IPv4 CIDRs; verify peer child-SA selector granularity before enabling",)
            if len(groups) > 1:
                overlap_actions += (f"Split Phase 2 into {len(groups)} held target tunnels with distinct remote networks; verify provisional unit allocations, route preference, zone membership and peer SAs before enabling any forwarding",)
            behavior_actions = tuple(
                f"Source Phase 2 {child.name}: {field.replace('_', '-')} enabled; verify target initiation and liveness behavior"
                for child in kids for field in ("auto_negotiate", "keepalive")
                if _field(child, "ipsec_phase2", field, evidence) == "enable")
            legacy_actions = (("Legacy DH groups " + ", ".join(legacy) +
                               "; confirm non-FIPS target support and coordinate stronger peer crypto before use"),) if legacy else ()
            if legacy_ciphers:
                legacy_actions += ("Legacy encryption " + ", ".join(legacy_ciphers) +
                                   "; confirm non-FIPS target support and coordinate stronger peer crypto before use",)
            # A standalone crypto profile cannot activate forwarding. Only
            # assumptions about that profile's own semantics hold its export.
            # Gateway endpoints, DPD, selectors and routing remain candidate-only.
            ike_fields = {"ike_version", "proposal", "dhgrp", "keylife"}
            esp_fields = {"proposal", "pfs", "dhgrp", "keylife_type", "keylifeseconds"}
            ike_assumed = any(kind == "ipsec_phase1" and field in ike_fields
                              for _, kind, _, field in evidence.assumptions)
            ike_legacy = bool(set(group) & VPN_LEGACY_GROUPS or set(cipher) & VPN_LEGACY_CIPHERS)
            ike_held = ike_assumed or ike_legacy
            # Never merge held profiles into executable profile identities.
            ike_name = _name("ike", ike, cipher, digest, group, life, "provisional") if ike_held else _name("ike", ike, cipher, digest, group, life)
            ike_status = PANMigrationStatus.MANUAL_REVIEW if ike_held else PANMigrationStatus.SUPPORTED
            ike_warnings = (("Provisional firmware defaults; profile export held",) if ike_assumed else ()) + (legacy_actions if ike_legacy else ())
            default_actions = tuple(
                f"Assumed FortiOS {value.version} "
                + ("endpoint selection (unverified default): " if value.origin == "PROVISIONAL_ENDPOINT" else "default: ")
                + f"{kind} {name} / {field} = {value.value}; verify source completeness"
                for (_, kind, name, field), value in sorted(evidence.assumptions.items()))
            backup_actions = tuple(
                f"Native backup inferred FortiOS {value.version} default: {kind} {name} / {field} = {value.value}; "
                "recognized scoped backup structure, not device-verified"
                for (_, kind, name, field), value in sorted(evidence.backup_defaults.items()))
            dpd_actions = (f"Source DPD {dpd}; verify equivalent target liveness and retry settings",) if dpd != "disable" else ()
            device_actions = ("Source net-device enabled; verify per-tunnel interface, routing and kernel-device semantics",) if parent.net_device == "enable" else ()
            gateway_name = _name("gw", vdom, name)
            ike_ref = (parent_ref,)
            previous = ike_profiles.get(ike_name)
            if previous:
                ike_ref = tuple(dict.fromkeys((*previous.source_contributors, parent_ref)))
            base = dict(source_vdom=vdom, source_kind="ipsec_phase1", source_name=name, target_vsys=vsys,
                        status=PANMigrationStatus.MANUAL_REVIEW,
                        warnings=("Secure target credential and validate VPN before enabling forwarding",))
            ike_profiles[ike_name] = PlannedIKECryptoProfile(
                **{**base, "target_vsys": None, "status": ike_status, "warnings": ike_warnings},
                source_object_type="ike_crypto_profile", target_name=ike_name,
                source_contributors=ike_ref, encryption=cipher, hash_algorithms=digest,
                dh_groups=group, lifetime_seconds=life, ike_version=ike)
            gateways.append(PlannedIKEGateway(
                **base, source_object_type="ike_gateway", target_name=gateway_name,
                ike_version=ike, exchange_mode=mode, interface=interface, local_address=local,
                peer_type=peer_type, peer_address=peer, authentication="pre-shared-key",
                crypto_profile=ike_name, nat_traversal=nat, dead_peer_detection=dpd != "disable",
                fragmentation=frag, completion_actions=("Configure the pre-shared key securely on the target",
                    "Check target object names for collisions before applying any VPN profile",
                    "Verify peer identity, target interface ownership and routing before enabling the tunnel",
                    *_tunnel_completion_actions(source, parent), *default_actions, *backup_actions, *dpd_actions, *endpoint_actions, *device_actions,
                    *behavior_actions, *legacy_actions, *overlap_actions)))
            for unit, (crypto, selectors) in zip(units, groups):
                ec, eh, eg, el, replay = crypto
                group_refs = tuple(sorted({ref for contributors in selectors.values() for ref in contributors},
                                          key=lambda ref: ref.source_name or ""))
                group_names = {ref.source_name for ref in group_refs}
                esp_assumed = any(kind == "ipsec_phase2" and child_name in group_names and field in esp_fields
                                  for _, kind, child_name, field in evidence.assumptions)
                esp_legacy = bool({eg} & VPN_LEGACY_GROUPS or set(ec) & VPN_LEGACY_CIPHERS)
                esp_held = esp_assumed or esp_legacy
                esp_name = _name("esp", crypto, "provisional") if esp_held else _name("esp", crypto)
                esp_status = PANMigrationStatus.MANUAL_REVIEW if esp_held else PANMigrationStatus.SUPPORTED
                esp_warnings = (("Provisional firmware defaults; profile export held",) if esp_assumed else ()) + (legacy_actions if esp_legacy else ())
                previous = esp_profiles.get(esp_name)
                esp_ref = tuple(dict.fromkeys((*previous.source_contributors, *group_refs))) if previous else group_refs
                esp_profiles[esp_name] = PlannedIPsecCryptoProfile(
                    **{**base, "target_vsys": None, "status": esp_status, "warnings": esp_warnings},
                    source_object_type="ipsec_crypto_profile", target_name=esp_name,
                    source_contributors=esp_ref, encryption=ec, authentication=eh, dh_group=eg,
                    lifetime_seconds=el)
                proxies = tuple(PlannedVPNProxyID(_name("id", selector), *selector, tuple(contributors))
                                for selector, contributors in sorted(selectors.items()))
                tunnel_name = (_name("vpn", vdom, name, crypto) if len(groups) > 1
                               else _name("vpn", vdom, name))
                tunnels.append(PlannedIPsecTunnel(
                    **base, source_object_type="ipsec_tunnel", target_name=tunnel_name,
                    source_contributors=group_refs, ike_gateway=gateway_name, crypto_profile=esp_name,
                    interface=unit, replay=replay, proxy_ids=proxies))
            issue("VPN_AUTHENTICATION_REQUIRED", "Configure the target pre-shared key securely; VPN export is held",
                  parent_ref, PANMigrationStatus.MANUAL_REVIEW)
        except VPNBlocked as exc:
            for ref in (parent_ref, *refs):
                issue(exc.code, f"VPN requires review: {exc.field}", ref)
    for key, rows in children.items():
        if key not in parents:
            for child in rows:
                issue("VPN_ORPHAN_PHASE2", "Phase 2 has no route-based parent in its VDOM", _ref("ipsec_phase2", child))
    for kind in ("ipsec_policy_phase1", "ipsec_policy_phase2"):
        for item in collection_at(source, (COLLECTION_DOMAINS[kind], kind)):
            issue("VPN_TYPE_OUT_OF_SCOPE", "Policy-based VPN is outside the site-to-site conversion scope", _ref(kind, item))
    return VPNPlanningResult(tuple(ike_profiles.values()), tuple(esp_profiles.values()),
                             tuple(gateways), tuple(tunnels), tuple(issues))


def vpn_candidate_details(plan, *, profile_allowed=None):
    """Project only typed, non-secret target fields into the offline report."""
    gateways = {item.target_name: item for item in plan.ike_gateways}
    ike = {item.target_name: item for item in plan.ike_crypto_profiles}
    esp = {item.target_name: item for item in plan.ipsec_crypto_profiles}
    result = []
    for tunnel in plan.ipsec_tunnels:
        gateway = gateways.get(tunnel.ike_gateway)
        if gateway is None:
            continue
        ike_profile = ike.get(gateway.crypto_profile)
        esp_profile = esp.get(tunnel.crypto_profile)
        if not ike_profile or not esp_profile:
            continue
        provisional = any(action.startswith("Assumed FortiOS ") for action in gateway.completion_actions)
        legacy = bool((set(ike_profile.dh_groups) | {esp_profile.dh_group}) & VPN_LEGACY_GROUPS
                      or (set(ike_profile.encryption) | set(esp_profile.encryption)) & VPN_LEGACY_CIPHERS)
        if profile_allowed and not all(
                profile_allowed(item) or (
                    item.status is PANMigrationStatus.MANUAL_REVIEW
                    and any(warning.startswith(("Provisional firmware defaults", "Legacy "))
                            for warning in item.warnings))
                for item in (ike_profile, esp_profile)):
            continue
        result.append({
            "source_vdom": tunnel.source_vdom,
            "source_name": tunnel.source_name,
            "target_vsys": tunnel.target_vsys,
            "status": "ACTION_REQUIRED",
            "gateway": asdict(gateway),
            "ike_crypto_profile": asdict(ike_profile),
            "ipsec_crypto_profile": asdict(esp_profile),
            "tunnel": asdict(tunnel),
            "export_held": True,
            "source_defaults_provisional": provisional,
            "source_defaults_backup_inferred": any(action.startswith("Native backup inferred FortiOS ")
                                                   for action in gateway.completion_actions),
            "legacy_crypto_review_required": legacy,
        })
    return result


def attach_vpn_interfaces(plan, source, options):
    """Keep source tunnel addressing visible while credential-dependent output is held."""
    tunnels = defaultdict(list)
    for tunnel in plan.ipsec_tunnels:
        tunnels[(tunnel.source_vdom, tunnel.source_name)].append(tunnel)
    parents = {(p.vdom or "root", p.name): p for p in source.vpn.ipsec_phase1}
    interfaces = []
    for item in plan.interfaces:
        key = (item.source_vdom or "root", item.source_name)
        if key in tunnels and key in parents:
            mapping = options.vdoms.get(key[0])
            item = replace(item, interface_family="tunnel", target_name=tunnels[key][0].interface,
                           ipv4_addresses=_tunnel_addresses(source, parents[key]),
                           virtual_router=getattr(mapping, "virtual_router", None),
                           status=PANMigrationStatus.MANUAL_REVIEW,
                           warnings=("VPN forwarding is held until secure gateway completion",))
        interfaces.append(item)
    present = {(item.source_vdom or "root", item.source_name, item.target_name) for item in interfaces}
    for key, group in tunnels.items():
        if key not in parents:
            continue
        for tunnel in group:
            if (*key, tunnel.interface) in present:
                continue
            # Unaddressed provisional target units never become source records.
            mapping = options.vdoms.get(key[0])
            reason = ("Provisional split tunnel interface; verify ownership and routing before enabling forwarding"
                      if len(group) > 1 else
                      "Source tunnel interface missing; verify addressing and ownership before enabling forwarding")
            interfaces.append(PlannedInterface(
                source_vdom=key[0], source_kind="ipsec_phase1", source_name=key[1],
                source_object_type="interface", target_name=tunnel.interface,
                target_vsys=tunnel.target_vsys, interface_family="tunnel",
                virtual_router=getattr(mapping, "virtual_router", None),
                status=PANMigrationStatus.MANUAL_REVIEW, warnings=(reason,),
            ))
    return replace(plan, interfaces=tuple(interfaces))
