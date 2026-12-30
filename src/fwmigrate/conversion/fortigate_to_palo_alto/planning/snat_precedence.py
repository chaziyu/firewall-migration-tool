"""Prove disjoint IPv4 source domains for policy-derived SNAT.

Only explicit static address objects and groups are eligible. Other match
dimensions are intentionally ignored: disjoint source domains suffice, but
overlapping source domains do not establish overlapping full policies.
"""
from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at
from ipaddress import IPv4Address, IPv4Network

from ...interval_partition import compare_ordered


class SourceAddressProof:
    def __init__(self, source):
        self.objects = {}
        self.cache = {}
        self.proofs = {}
        self.remaining_proofs = 256
        for family in ("addresses", "address_groups", "vips", "vip_groups", "wildcard_fqdns"):
            for item in collection_at(source, (COLLECTION_DOMAINS[family], family)) or ():
                if getattr(item, "address_family", "ipv4") != "ipv4":
                    continue
                self.objects.setdefault((item.vdom or "root", item.name), []).append((family, item))

    def _resolve(self, vdom, name, seen):
        if name in seen or len(seen) >= 32:
            return None
        key = (vdom, name)
        if key in self.cache:
            return self.cache[key]
        matches = self.objects.get(key, ())
        result = None
        if not matches and name == "all":
            result = ((0, (1 << 32) - 1),)
        elif len(matches) == 1:
            family, row = matches[0]
            if family == "address_groups":
                if (row.type in {None, "default"} and row.category in {None, "default"}
                        and row.exclude in {None, "disable"} and not row.exclude_members
                        and not row.tagging and not row.raw_extra
                        and row.members and len(row.members) <= 128):
                    intervals = []
                    for member in row.members:
                        part = self._resolve(vdom, member, seen | {name})
                        if part is None or len(intervals) + len(part) > 128:
                            break
                        intervals.extend(part)
                    else:
                        result = tuple(intervals) or None
            elif family == "addresses":
                if (not row.raw_extra and not row.tagging and row.associated_interface in {None, "any"}
                        and row.interface is None
                        and not any(getattr(row, field, None) for field in
                                    ("country", "macaddr", "sub_type", "obj_tag", "obj_type", "tag_type",
                                     "fqdn", "wildcard", "wildcard_fqdn", "ip6"))):
                    try:
                        if row.type == "iprange" and row.start_ip and row.end_ip and not row.subnet:
                            start, end = int(IPv4Address(row.start_ip)), int(IPv4Address(row.end_ip))
                            if start <= end:
                                result = ((start, end),)
                        elif row.type in {None, "ipmask"} and row.subnet and not row.start_ip and not row.end_ip:
                            network = IPv4Network("/".join(row.subnet.split()), strict=False)
                            result = ((int(network.network_address), int(network.broadcast_address)),)
                    except ValueError:
                        pass
        # Cache successes only. A recursion/depth failure may depend on its caller.
        if result is not None:
            self.cache[key] = result
        return result

    def _policy_source(self, policy):
        if (not policy.srcaddr or len(policy.srcaddr) > 128
                or getattr(policy, "srcaddr_negate", None) not in {None, "disable"}
                or getattr(policy, "srcaddr6", None) is not None
                or getattr(policy, "dstaddr6", None) is not None
                or getattr(policy, "srcaddr6_negate", None) not in {None, "disable"}
                or getattr(policy, "internet_service_src", None) not in {None, "disable"}
                or any(getattr(policy, field, None) for field in
                       ("internet_service_src_name", "internet_service_src_group", "internet_service_src_custom",
                        "internet_service_src_custom_group", "vpntunnel"))
                or set(getattr(policy, "raw_extra", {})) - {"uuid", "global-label", "label", "send-deny-packet"}):
            return None
        intervals = []
        for name in policy.srcaddr:
            part = self._resolve(policy.vdom or "root", name, set())
            if part is None or len(intervals) + len(part) > 128:
                return None
            intervals.extend(part)
        return tuple(intervals)

    def disjoint(self, first, second):
        left, right = self._policy_source(first), self._policy_source(second)
        if not left or not right or (first.vdom or "root") != (second.vdom or "root"):
            return False
        key = (tuple(sorted(set(left))), tuple(sorted(set(right))))
        if key in self.proofs:
            return self.proofs[key]
        # Bound total work in addition to the per-comparison limit. Exhaustion
        # leaves the existing manual-review restriction in place.
        if not self.remaining_proofs:
            return False
        self.remaining_proofs -= 1
        # Exchanging two different labels preserves first-match behavior iff
        # the two represented unions do not intersect.
        a = tuple(((interval,), "first") for interval in left)
        b = tuple(((interval,), "second") for interval in right)
        proof = compare_ordered(((0, (1 << 32) - 1),), a + b, b + a,
                                left_default="outside", right_default="outside", complete=True,
                                max_regions=1024, max_operations=20000)
        self.proofs[key] = proof.status == "equivalent"
        return self.proofs[key]
