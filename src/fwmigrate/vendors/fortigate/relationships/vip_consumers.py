"""Scoped, configuration-only VIP consumers for reporting."""
from collections import defaultdict

from .references import ReferenceKind, resolve_scoped_reference
from .references.models import owned_vdom


def vip_policy_references(config, references):
    """Return resolved policy IDs by VIP identity, not reachability or rule matches."""
    consumers = defaultdict(list)
    for policy in config.firewall.firewall_policies:
        if policy.policy_id is None:
            continue
        scope = owned_vdom(policy)
        if scope is None:
            continue
        for family, names, vip_kind, group_kind, address_kind, address_group_kind in (
            ("ipv4", policy.dstaddr, ReferenceKind.VIP, ReferenceKind.VIP_GROUP,
             ReferenceKind.ADDRESS, ReferenceKind.ADDRESS_GROUP),
            ("ipv6", policy.dstaddr6, ReferenceKind.VIP6, ReferenceKind.VIP_GROUP6,
             ReferenceKind.ADDRESS6, ReferenceKind.ADDRESS_GROUP6),
        ):
            pending = list(names or ())
            visited = set()
            while pending:
                name = pending.pop()
                if name in visited:
                    continue
                visited.add(name)
                statuses = [resolve_scoped_reference(references, kind=kind, vdom=scope, name=name)
                            for kind in (vip_kind, group_kind, address_kind, address_group_kind)]
                if any(status == "Ambiguous" for status, _ in statuses):
                    continue
                if sum(status == "Resolved" for status, _ in statuses) != 1:
                    continue
                if statuses[0][0] == "Resolved":
                    ids = consumers[scope, family, name]
                    if policy.policy_id not in ids:
                        ids.append(policy.policy_id)
                elif statuses[1][0] == "Resolved":
                    pending.extend(statuses[1][1].members or ())
    return {key: tuple(ids) for key, ids in consumers.items()}
