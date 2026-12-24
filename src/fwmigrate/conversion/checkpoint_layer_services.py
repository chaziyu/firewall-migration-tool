"""Source-owned TCP/UDP rectangles for bounded layer intersections.

Only explicit, simple transport services qualify. Returning None is not an
empty match; it means no proof from the collected source evidence.
"""
from .checkpoint_static_match import normalize_ports

_MAX_BOXES = 64


def _ports(value):
    normalized = normalize_ports(value)
    if normalized is None:
        return None
    return tuple(tuple(map(int, part.split("-"))) if "-" in part else (int(part), int(part))
                 for part in normalized.split(","))


def _identity(ref):
    if isinstance(ref, str):
        return None, ref
    if isinstance(ref, dict):
        return ref.get("uid"), ref.get("name")
    return getattr(ref, "uid", None), getattr(ref, "name", None)


class LayerServiceSets:
    def __init__(self, scoped):
        self.by_uid = {}
        self.by_name = {}
        for row in (*getattr(scoped, "services", ()), *getattr(scoped, "service_groups", ())):
            if row.uid:
                self.by_uid.setdefault(row.uid, []).append(row)
            if row.name:
                self.by_name.setdefault(row.name.casefold(), []).append(row)

    def resolve(self, ref):
        uid, name = _identity(ref)
        if uid:
            rows = self.by_uid.get(uid, ())
            if len(rows) != 1 or name and rows[0].name != name:
                return None
        elif name:
            rows = tuple({id(row): row for row in (*self.by_uid.get(name, ()),
                         *self.by_name.get(name.casefold(), ()))}.values())
        else:
            return None
        if len(rows) != 1:
            return None
        row = rows[0]
        kind = (getattr(row, "object_type", None) or "").lower()
        if kind not in {"service-tcp", "service-udp"}:
            return None
        proto = 6 if kind == "service-tcp" else 17
        expected = "tcp" if proto == 6 else "udp"
        if any(getattr(row, field, None) is not None for field in
               ("match", "session_timeout", "members", "icmp_type", "icmp_code")):
            return None
        if getattr(row, "protocol", None) is not None and str(row.protocol).lower() not in {expected, str(proto)}:
            return None
        if getattr(row, "ip_protocol", None) is not None and str(row.ip_protocol) != str(proto):
            return None
        if (getattr(row, "raw_extra", {}) or {}).keys() - {"domain_metadata", "meta-info", "icon", "read-only"}:
            return None
        dst = _ports(getattr(row, "port", None))
        src = ((0, 65535),) if getattr(row, "source_port", None) is None else _ports(row.source_port)
        if not src or not dst or len(src) * len(dst) > _MAX_BOXES:
            return None
        return tuple((proto, a, b) for a in src for b in dst)


def relationship(left, right):
    """Return disjoint/left/right only for a proved rectangle relationship.

    A union may cover another union without a single containing rectangle;
    that case remains unknown rather than assuming containment.
    """
    if not left or not right or len(left) > _MAX_BOXES or len(right) > _MAX_BOXES:
        return None
    def overlaps(a, b):
        return a[0] == b[0] and all(x <= v and u <= y for (x,y), (u,v) in zip(a[1:], b[1:]))
    def contains(a, b):
        return a[0] == b[0] and all(x <= u <= v <= y for (x,y), (u,v) in zip(a[1:], b[1:]))
    if not any(overlaps(a,b) for a in left for b in right):
        return "disjoint"
    if all(any(contains(b,a) for b in right) for a in left):
        return "left"
    if all(any(contains(a,b) for a in left) for b in right):
        return "right"
    return None
