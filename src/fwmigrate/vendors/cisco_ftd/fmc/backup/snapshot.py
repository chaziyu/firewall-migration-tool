"""Revision-bound VMS VPN evidence. Never retain XML or authentication material."""
from collections import Counter, defaultdict
from ipaddress import ip_address, IPv4Address, IPv4Network
import re
import xml.etree.ElementTree as ET
import zipfile
import zlib

from ...model import (
    CiscoFTDAddressPool, CiscoFTDIPsecProposal, CiscoFTDGroupPolicy, CiscoFTDNativeResource, CiscoFTDRAVPNConnectionProfile,
    CiscoFTDRAVPNPolicy, CiscoFTDReference, CiscoFTDS2SVPNEndpoint, CiscoFTDS2SVPNTopology,
)
from .mapper import _text
from ...model.inspection import CiscoFTDArchivedFileMalwareSettings, CiscoFTDArchivedSSLPolicySettings

_MAX_XML = 24 * 1024**2
_RA = "RA.VPNH.SUBTOPO.REMOTE_ACCESS"
_S2S = "VPNH.SUBTOPO.POINT_TO_POINT"
_INSPECTION = {
    "FilesMalwareSettings": ("file-type", "max-capture-size", "min-capture-size", "malware-limit",
                             "max-sandbox-size", "min-sandbox-size", "cloud-timeout"),
    "SSLPolicySettings": ("ssl-policy",),
}
_FIELDS = {
    **_INSPECTION,
    "IPSecProposalBase": ("ike2-enabled", "ike1-enabled", "life-time-seconds", "life-time-kilobytes",
                          "route-based", "pfs", "mode-type", "modulus-group", "transform-sets2", "routing-method", "crypto-map-type", "rri"),
    "IPSecSettings": ("ipsec-lifetime-in-sec", "ipsec-lifetime-in-kB", "nat-keepalive", "ike-keepalive-interval", "ike-keepalive-retry",
                      "remote-access-trustpoint", "enable-split-tunneling", "enable-default-route", "use-iKE"),
    "IkeProposal": ("ike2-bbs",),
    "IKEV2AuthPolicy": ("accept-remote-conns", "global-pki-trustpoint"),
    "WebVPNAccessPolicy": ("interface-list", "port-number", "dtls-port-number", "fallback-cert-id",
                           "ikev2-ecdsa-cert-id", "ikev2-rsa-cert-id", "cert-auth-time-out"),
    "WebVPNSettingsPolicy": ("http-port", "dtls-port"),
    "WebVPNUserGroupPolicy": ("user-group-ids",),
    "F1TunnelGroupPolicy": ("authentication-type", "authorization-required", "secondary-authentication-required",
                            "global-address-pools", "authentication-server-group", "authentication-realm",
                            "authorization-server-group", "authorization-realm", "accounting-server-group",
                            "saml-idp-trustpoint", "authentication-saml", "authentication-server-group-use-local"),
    "ASA_Group_Policy": ("ike1-enabled", "ike2-enabled", "is-internal", "ssl-enabled", "vpn-filter-bB", "ssl-anyconnect-enabled",
                         "split-tunnel-network-standard-acl", "split-tunnel-network-extended-acl",
                         "split-tunnel-networks-bB", "split-tunnel-dNSEnable", "primary-dns", "secondary-dns"),
    "TransformSet2": ("encryption-list", "integrity-list"),
    "Ike2": ("priority", "lifetime", "encryption-list", "dh-grp-list", "integrity-list", "prf-list"),
    "ProtectedNetwork": ("network-id", "acl-id", "interface-role-id"),
    "VpnDevice": ("device-id", "certificate-map-id"),
    "VpnInterface": ("interface-role-id", "vpn-type", "VTI", "tunnel-source-interface-id", "connection-type",
                     "vpn-filter-acl-id", "remote-vpn-filter-acl-id", "from-interface-id", "primary-interface"),
    "VpnTopoSettingsPolicy": ("selected-technology",),
}


def _read_snapshot(path):
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if (len(entries) > 2 or {e.filename for e in entries} - {"snapshot.xml", "dcsnapshot.xml"}
                or sum(e.filename == "snapshot.xml" for e in entries) != 1):
            raise ValueError
        entry = archive.getinfo("snapshot.xml")
        if entry.file_size > _MAX_XML or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ValueError
        with archive.open(entry) as stream:
            data = stream.read(_MAX_XML + 1)
        if len(data) != entry.file_size or b"\x00" in data or re.search(br"<!(?!\[CDATA\[)", data) or data.count(b"<") > 600_000:
            raise ValueError
        root = ET.fromstring(data.decode("utf-8-sig"))
        if root.tag != "vms-policy-data" or root.get("version") != "3.0":
            raise ValueError
        return root


def _id(value):
    return value if value and re.fullmatch("[0-9]{1,24}", value) else None


def _settings(element, kind):
    result = {}
    for key in _FIELDS.get(kind, ()):
        values = [element.get(key), *(child.text for child in element.findall(key))]
        values = [_text(v) for v in values if v and re.fullmatch(r"[a-zA-Z0-9_.,: /+-]{1,256}", v)]
        if values:
            result[key] = values[0] if len(values) == 1 else values
    return result


def _pool(data):
    address = data.findtext("address")
    mask = data.findtext("mask")
    try:
        start, _, end = (address or "").partition("-")
        low, high = IPv4Address(start.strip()), IPv4Address((end or start).strip())
        if low > high or (mask and high not in IPv4Network(f"{low}/{mask}", strict=False)):
            return {}
    except ValueError:
        return {}
    return {"start_address": str(low), "end_address": str(high), "source_representation": {"mask": mask}}


def _group_settings(data):
    settings = _settings(data, "ASA_Group_Policy")
    for pair in data.findall("internal-group-avps"):
        key, value = pair.findtext("key"), pair.findtext("value")
        if key in {"gpSplitTunnelPolicy", "gpIPv6SplitTunnelPolicy", "gpSplitTunnelNetworkListStandard",
                   "gpSplitTunnelNetworkListExtended", "gpSplitDns", "gpSplitTunnelDnsEnable",
                   "gpVpnTunnelProtocolIKEv1", "gpVpnTunnelProtocolIKEv2", "gpVpnTunnelProtocolSSLAnyConnect"}:
            if value and re.fullmatch(r"[a-zA-Z0-9_.,: /+-]{1,256}", value):
                settings.setdefault(key, []).append(_text(value))
    return settings


def _inspection_settings(kind, values):
    if kind == "SSLPolicySettings":
        value = values.get("ssl-policy")
        return CiscoFTDArchivedSSLPolicySettings(ssl_policy_id=_id(value)).model_dump(exclude_none=True)
    numbers = {}
    for key in ("max-capture-size", "min-capture-size", "malware-limit", "max-sandbox-size",
                "min-sandbox-size", "cloud-timeout"):
        value = values.get(key)
        if isinstance(value, str) and re.fullmatch(r"[0-9]{1,12}", value):
            numbers[key.replace("-", "_")] = int(value)
    return CiscoFTDArchivedFileMalwareSettings(file_type=values.get("file-type"), **numbers).model_dump(exclude_none=True)


def _inspection_group_evidence(root):
    assignments = defaultdict(list)
    for src in root.findall("vms-policy-assignments/vms-assignment-src"):
        for target in src.findall("vms-assignment-target"):
            if _id(src.get("id")) and _id(target.get("id")):
                assignments[src.get("id"), src.get("type")].append({
                    "id": target.get("id"), "type": target.get("type") if target.get("type") in {
                        _RA, _S2S, "TARGET.NGFW.L3"} else None})
    groups = defaultdict(list)
    for group in root.findall("vms-policy-hierarchy/vms-policy-group"):
        key = group.get("id"), group.get("type")
        if not _id(key[0]):
            continue
        for node in group.findall("vms-policy-container/vms-policies/vms-policy"):
            if node.findtext("type") in _INSPECTION:
                groups[id(node)].append({"group_id": key[0], "targets": assignments.get(key, []),
                                         "effective_assignment_verified": False})
    return groups


def _bindings(settings, objects):
    result = {}
    for field, expected in (
        ("network-id", "Network"), ("interface-role-id", "InterfaceRole"),
        ("tunnel-source-interface-id", "InterfaceRole"), ("ike2-bbs", "Ike2"),
        ("transform-sets2", "TransformSet2"), ("global-address-pools", "PoolObjectIPv4"),
        ("authentication-server-group", "AAAGroupServer"), ("authorization-server-group", "AAAGroupServer"),
        ("accounting-server-group", "AAAGroupServer"), ("remote-access-trustpoint", "CAServer"),
        ("global-pki-trustpoint", "CAServer"), ("fallback-cert-id", "CAServer"),
        ("ikev2-rsa-cert-id", "CAServer"), ("ikev2-ecdsa-cert-id", "CAServer"),
    ):
        values = settings.get(field)
        for value in values if isinstance(values, list) else [values]:
            if not _id(value):
                continue
            matches = objects.get((value, expected), ())
            record = {"id": value, "kind": expected, "status": "Ambiguous" if matches else "Unresolved"}
            if len(matches) == 1:
                obj = matches[0]
                record.update(status="Resolved", name=_text(obj.findtext("name")))
                if expected == "Network":
                    literals = []
                    for node in obj.findall("data/networks")[:256]:
                        try:
                            address = str(ip_address(node.findtext("address") or ""))
                        except ValueError:
                            continue
                        mask = node.findtext("mask")
                        literals.append({"address": address, "mask": mask if mask and re.fullmatch(r"[0-9.:]{1,45}", mask) else None,
                                         "format": _text(node.findtext("format"))})
                    record["literals"] = literals
                if expected == "InterfaceRole":
                    record["patterns"] = [_text(n.text) for n in obj.findall("data/patterns")[:64] if n.text]
            result.setdefault(field, []).append(record)
    return result


def _project(config, root, audit):
    meta = config.source_metadata
    context = f"archive:{meta['archive_id']}/revision:{meta['revision']}"
    objects = defaultdict(list)
    for obj in root.findall("vms-reusable-objects/vms-object"):
        if _id(obj.get("id")) and obj.findtext("type") in {
                "Network", "InterfaceRole", "Ike2", "TransformSet2", "PoolObjectIPv4", "AAAGroupServer", "CAServer"}:
            objects[obj.get("id"), obj.findtext("type")].append(obj)
    parents = defaultdict(list)
    assignments = defaultdict(list)

    def base(node, kind, **attrs):
        return dict(name=_text(node.findtext("name")), source_id=_id(node.get("id")),
                    source_plane="fmc-backup-vms", source_context=context,
                    source_attributes={"native_type": kind, "snapshot_member": "snapshot.xml",
                                       "deployment_verified": False, **attrs})

    # Settings exist independently of the VPN assignment hierarchy. Never
    # treat a platform setting or an SSL file as a deployed policy.
    inspection_groups = _inspection_group_evidence(root)
    for node in root.iter("vms-policy"):
        kind = node.findtext("type")
        if kind in _INSPECTION and _id(node.get("id")):
            fields = base(node, kind, resource_type=kind, assignment_verified=False)
            values = _settings(node, kind)
            # Native numeric values remain codes unless their meaning is established.
            safe = {key: value for key, value in values.items()
                    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,12}", value)}
            states = {key: ("ABSENT" if node.get(key) is None and node.find(key) is None else
                            "NUMERIC" if key in safe else "UNVERIFIED_VALUE") for key in _INSPECTION[kind]}
            # These are policy settings, not complete file or decryption policies.
            typed = _inspection_settings(kind, safe)
            config.native_resources.append(CiscoFTDNativeResource(
                **fields, raw_extra={**safe, "typed_settings": typed, "field_states": states,
                                     "policy_group_evidence": inspection_groups.get(id(node), [])}))

    for vpn in root.findall("vms-prov-vpns/vms-vpn"):
        kind = vpn.findtext("type")
        if kind not in {"RA.VPNH.VPN", "VPNH.VPN"} or not _id(vpn.get("id")):
            audit["unsupported_vpn"] += 1
            continue
        ra = kind == "RA.VPNH.VPN"
        fields = base(vpn, kind, associated_device_id=_id(vpn.findtext("associated-device-id")))
        subs = vpn.findall("vpn-sub-sopology")  # Spelling in the native archive.
        fields["source_attributes"]["subtopology_ids"] = [_id(s.get("id")) for s in subs]
        fields["raw_extra"] = {"topology_settings": [
            _settings(node, "VpnTopoSettingsPolicy") for node in vpn.findall("policy-map/value/vms-policies/vms-policy")
            if node.findtext("type") == "VpnTopoSettingsPolicy"]}
        if ra:
            config.ra_vpn_policies.append(CiscoFTDRAVPNPolicy(**fields))
        else:
            config.s2s_vpn_topologies.append(CiscoFTDS2SVPNTopology(**fields))
        audit[kind] += 1
        for sub in subs:
            subtype = sub.findtext("type")
            sid = _id(sub.get("id"))
            if not sid or subtype != (_RA if ra else _S2S):
                audit["unsupported_subtopology"] += 1
                continue
            parents[sid, subtype].append(fields)
            for peer in sub.findall("peer"):
                if not _id(peer.get("id")):
                    audit["unsupported_peer"] += 1
                    continue
                details = base(peer, peer.findtext("type"), parent_topology_id=fields["source_id"],
                               parent_topology_name=fields["name"], subtopology_id=sid,
                               associated_device_id=_id(peer.findtext("associated-device-id")))
                details["raw_extra"] = {"policies": [
                    {"type": item.findtext("type"), "id": _id(item.get("id")),
                     "name": _text(item.findtext("name")), **_settings(item, item.findtext("type"))}
                    for item in peer.findall("policy-map/value/vms-policies/vms-policy")
                    if item.findtext("type") in {"VpnInterface", "VpnDevice", "ProtectedNetwork"}]}
                for policy in details["raw_extra"]["policies"]:
                    if links := _bindings(policy, objects):
                        policy["bindings"] = links
                associated = details["source_attributes"]["associated_device_id"]
                owner = fields["source_attributes"]["associated_device_id"]
                details["source_attributes"]["device_relation"] = (
                    "same-device" if associated and owner and associated == owner else
                    "different-device" if associated and owner else "unverified")
                if ra:
                    details["source_attributes"]["resource_type"] = "VPNPeer"
                    config.native_resources.append(CiscoFTDNativeResource(**details))
                else:
                    config.s2s_vpn_endpoints.append(CiscoFTDS2SVPNEndpoint(**details, peer_type=peer.findtext("type")))

    for src in root.findall("vms-policy-assignments/vms-assignment-src"):
        for target in src.findall("vms-assignment-target"):
            if target.get("type") in {_RA, _S2S} and _id(src.get("id")):
                assignments[src.get("id"), src.get("type")].append((target.get("id"), target.get("type")))
    for obj in root.findall("vms-reusable-objects/vms-object"):
        kind = obj.findtext("type")
        data = obj.find("data")
        if kind not in {"ASA_Group_Policy", "Ike2", "PoolObjectIPv4", "TransformSet2"} or data is None or not _id(obj.get("id")):
            continue
        fields = base(obj, kind)
        fields["raw_extra"] = _settings(data, kind)
        if kind == "PoolObjectIPv4":
            pool = _pool(data)
            if not pool:
                audit["unverified_address_pool"] += 1
            config.address_pools.append(CiscoFTDAddressPool(**fields, address_family="IPv4", **pool))
        elif kind == "TransformSet2":
            def algorithms(key):
                values = fields["raw_extra"].get(key)
                return values if isinstance(values, list) else [values] if values else None
            config.ipsec_proposals.append(CiscoFTDIPsecProposal(
                **fields, encryption_algorithms=algorithms("encryption-list"), integrity_algorithms=algorithms("integrity-list")))
        elif kind == "ASA_Group_Policy":
            settings = fields["raw_extra"] = _group_settings(data)
            modes = settings.get("gpSplitTunnelPolicy", ())
            config.group_policies.append(CiscoFTDGroupPolicy(
                **fields, split_tunnel_policy=modes[0] if len(modes) == 1 else None, split_dns=settings.get("gpSplitDns")))
        else:
            from .snapshot_vpn_settings import project_ike_policy

            config.ike_policies.append(project_ike_policy(fields))

    groups = root.findall("vms-policy-hierarchy/vms-policy-group")
    identities = Counter((g.get("id"), g.get("type")) for g in groups)
    for group in groups:
        key = group.get("id"), group.get("type")
        targets = assignments.get(key, [])
        if not targets:
            continue
        matches = parents.get(targets[0], []) if len(targets) == 1 and identities[key] == 1 else []
        parent = matches[0] if len(matches) == 1 else {}
        if not parent:
            audit["unverified_assignment"] += 1
        for node in group.findall("vms-policy-container/vms-policies/vms-policy"):
            kind = node.findtext("type")
            if kind in _INSPECTION:
                continue
            if not _id(node.get("id")) or kind not in _FIELDS:
                audit["unsupported_policy"] += 1
                continue
            fields = base(node, kind, policy_group_id=key[0], subtopology_ids=[_id(t[0]) for t in targets],
                          parent_policy_id=parent.get("source_id"), parent_policy_name=parent.get("name"))
            fields["raw_extra"] = _settings(node, kind)
            bindings = _bindings(fields["raw_extra"], objects)
            if bindings:
                fields["raw_extra"]["bindings"] = bindings
            if kind == "F1TunnelGroupPolicy" and all(t[1] == _RA for t in targets):
                default = _id(node.get("default-group-policy-bb-id"))
                config.ra_vpn_connection_profiles.append(CiscoFTDRAVPNConnectionProfile(
                    **fields, parent_policy_id=parent.get("source_id"), parent_policy_name=parent.get("name"),
                    address_pools=[CiscoFTDReference(source_id=entry["id"])
                                   for entry in bindings.get("global-address-pools", [])] or None,
                    authentication_method=_text(node.findtext("authentication-type")),
                    default_group_policy=CiscoFTDReference(source_id=default) if default else None))
            else:
                from .snapshot_vpn_settings import project_vpn_setting

                if not project_vpn_setting(config, kind, fields, parent=parent,
                                           s2s=bool(targets) and all(t[1] == _S2S for t in targets),
                                           ra=bool(targets) and all(t[1] == _RA for t in targets)):
                    fields["source_attributes"]["resource_type"] = "VPNPolicy"
                    config.native_resources.append(CiscoFTDNativeResource(**fields))


def add_snapshot_vpn(config, path):
    audit = Counter()
    status = "UNAVAILABLE"
    if path is not None:
        try:
            root = _read_snapshot(path)
        except (OSError, ValueError, ET.ParseError, zipfile.BadZipFile, RuntimeError, EOFError, zlib.error):
            audit["unreadable_snapshot"] += 1
        else:
            _project(config, root, audit)
            from .snapshot_config import add_snapshot_configuration
            from .snapshot_objects import add_snapshot_objects

            add_snapshot_configuration(config, root)
            add_snapshot_objects(config, root)
            status = "PARTIAL"
            config.source_metadata["coverage"]["vpn"] = {
                "status": status, "reason": "Archived VMS snapshot. Deployment and effective assignments unverified."}
    config.source_metadata["vms_vpn"] = {"status": status, "counts": dict(audit)}
