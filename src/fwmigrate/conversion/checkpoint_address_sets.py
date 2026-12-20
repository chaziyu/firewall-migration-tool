"""Bounded exact IPv4 set resolution for Check Point group exclusions.

No DNS, dynamic address, empty-group or IPv6 defaults are inferred.
Materialized groups are snapshots of explicit static source values.
"""
from ipaddress import IPv4Address, IPv4Network

MAX_INTERVALS = 128


class StaticAddressError(ValueError):
    pass


def merge_intervals(intervals):
    merged = []
    for lo, hi in sorted(intervals):
        if not 0 <= lo <= hi <= 0xffffffff:
            raise StaticAddressError("INVALID_IPV4_INTERVAL")
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
        else:
            merged.append((lo, hi))
    if len(merged) > MAX_INTERVALS:
        raise StaticAddressError("EXCLUSION_INTERVAL_LIMIT")
    return tuple(merged)


def subtract_intervals(included, excluded):
    """Subtract unions of closed integer intervals without expanding IPs."""
    result = []
    removed = merge_intervals(excluded)
    for lo, hi in merge_intervals(included):
        cursor = lo
        for start, end in removed:
            if end < cursor:
                continue
            if start > hi:
                break
            if start > cursor:
                result.append((cursor, start - 1))
            cursor = max(cursor, end + 1)
            if cursor > hi:
                break
        if cursor <= hi:
            result.append((cursor, hi))
    return merge_intervals(result)


class StaticAddressSets:
    def __init__(self, scoped):
        self.by_uid = {}
        self.by_name = {}
        self.kinds = {}
        self.cache = {}
        self.work = 50000
        for family in ("hosts", "networks", "address_ranges", "groups", "groups_with_exclusion",
                       "dns_domains", "wildcard_addresses", "dynamic_addresses", "updatable_objects",
                       "security_zones"):
            for row in getattr(scoped, family, ()) or ():
                self.kinds[id(row)] = family
                if row.uid:
                    self.by_uid.setdefault(row.uid, []).append(row)
                if row.name:
                    self.by_name.setdefault(row.name.casefold(), []).append(row)

    def _spend(self, amount):
        self.work -= amount
        if self.work < 0:
            raise StaticAddressError("EXCLUSION_WORK_LIMIT")

    def _reference(self, ref):
        if isinstance(ref, str):
            uid, name = None, ref
        elif isinstance(ref, dict):
            uid, name = ref.get("uid"), ref.get("name")
        else:
            uid, name = getattr(ref, "uid", None), getattr(ref, "name", None)
        if uid:
            matches = self.by_uid.get(uid, ())
            if len(matches) != 1 or name and name != matches[0].name:
                raise StaticAddressError("EXCLUSION_REFERENCE_UNRESOLVED")
        elif name:
            matches = {id(row): row for row in (*self.by_uid.get(name, ()), *self.by_name.get(name.casefold(), ()))}
            matches = tuple(matches.values())
        else:
            matches = ()
        if len(matches) != 1:
            raise StaticAddressError("EXCLUSION_REFERENCE_UNRESOLVED")
        return matches[0]

    def resolve(self, row, active=frozenset()):
        identity = id(row)
        if identity in active or len(active) >= 32:
            raise StaticAddressError("EXCLUSION_GROUP_CYCLE_OR_DEPTH")
        if identity in self.cache:
            return self.cache[identity]
        self._spend(1)
        family = self.kinds.get(identity)
        if (getattr(row, "raw_extra", {}) or {}).keys() - {"domain_metadata", "meta-info", "icon", "read-only"}:
            raise StaticAddressError("EXCLUSION_UNVERIFIED_SOURCE_FIELDS")
        if any(getattr(row, field, None) is not None for field in ("ipv6_address", "subnet6", "mask_length6")):
            raise StaticAddressError("EXCLUSION_IPV6_UNSUPPORTED")
        address_fields = {"ipv4_address", "ip_address", "subnet4", "network", "mask_length4",
                          "ipv4_address_first", "ipv4_address_last", "fqdn"}
        allowed_fields = {"hosts": {"ipv4_address", "ip_address"},
                          "networks": {"subnet4", "network", "mask_length4"},
                          "address_ranges": {"ipv4_address_first", "ipv4_address_last"}}.get(family, set())
        if any(getattr(row, field, None) is not None for field in address_fields - allowed_fields):
            raise StaticAddressError("EXCLUSION_CONFLICTING_ADDRESS")
        next_active = active | {identity}
        try:
            if family == "hosts":
                raw = getattr(row, "ipv4_address", None) or getattr(row, "ip_address", None)
                if getattr(row, "ipv4_address", None) and getattr(row, "ip_address", None) and row.ipv4_address != row.ip_address:
                    raise StaticAddressError("EXCLUSION_CONFLICTING_ADDRESS")
                value = int(IPv4Address(raw))
                result = ((value, value),)
            elif family == "networks":
                raw = getattr(row, "subnet4", None) or getattr(row, "network", None)
                mask = getattr(row, "mask_length4", None)
                if getattr(row, "subnet4", None) and getattr(row, "network", None) and row.subnet4 != row.network:
                    raise StaticAddressError("EXCLUSION_CONFLICTING_ADDRESS")
                if not raw or mask is None and "/" not in raw:
                    raise StaticAddressError("EXCLUSION_NETWORK_MASK_REQUIRED")
                network = IPv4Network(f"{raw}/{mask}" if mask is not None else raw, strict=True)
                result = ((int(network.network_address), int(network.broadcast_address)),)
            elif family == "address_ranges":
                result = merge_intervals(((int(IPv4Address(row.ipv4_address_first)),
                                           int(IPv4Address(row.ipv4_address_last))),))
            elif family == "groups":
                members = row.members or ()
                if not 1 <= len(members) <= 256:
                    raise StaticAddressError("EXCLUSION_GROUP_EMPTY_OR_LIMIT")
                result = ()
                for member in members:
                    self._spend(1)
                    part = self.resolve(self._reference(member), next_active)
                    self._spend(len(result) + len(part))
                    result = merge_intervals((*result, *part))
            elif family == "groups_with_exclusion":
                included = self.resolve(self._reference(row.include), next_active)
                excluded = self.resolve(self._reference(row.except_), next_active)
                self._spend(len(included) * len(excluded))
                result = subtract_intervals(included, excluded)
            else:
                raise StaticAddressError("EXCLUSION_NON_STATIC_ADDRESS")
        except StaticAddressError:
            raise
        except (AttributeError, ValueError, TypeError) as exc:
            raise StaticAddressError("EXCLUSION_ADDRESS_VALUE_UNSUPPORTED") from exc
        if not result:
            # Historic Check Point versions have special empty-group matching.
            # Never emit an empty target group as an assumed empty predicate.
            raise StaticAddressError("EXCLUSION_EMPTY_RESULT_UNSUPPORTED")
        self.cache[identity] = result
        return result
