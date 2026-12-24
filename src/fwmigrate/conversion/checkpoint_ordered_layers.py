"""Bounded Check Point ordered-layer flattening, not a universal rule model.

An Accept branch continues into the next layer; Drop terminates. Preserve
first-match behavior by recursively emitting every branch and its cleanup.
Only intersections expressible using existing, resolved operands are allowed.
"""
from dataclasses import dataclass
from types import SimpleNamespace

from .checkpoint_static_match import resolve_index, special_any
from .checkpoint_address_sets import StaticAddressSets, StaticAddressError, merge_intervals, subtract_intervals
from .checkpoint_layer_services import LayerServiceSets, relationship

ALL_PACKAGE_LAYERS = "All package layers"
MAX_RULES = 512
MAX_WORK = 12000


class LayerProofError(ValueError):
    pass


def ref_identity(ref):
    if isinstance(ref, str):
        return None, ref
    if isinstance(ref, dict):
        return ref.get("uid"), ref.get("name")
    return getattr(ref, "uid", None), getattr(ref, "name", None)


@dataclass(frozen=True)
class Operand:
    # None means explicitly verified Any, not an absent field.
    keys: frozenset | None
    refs: tuple
    intervals: tuple | None = None
    service_boxes: tuple | None = None


ANY = Operand(None, ("Any",))


def resolve_operand(refs, index, static_sets=None, service_sets=None):
    if not refs or len(refs) > 128:
        raise LayerProofError("LAYER_MATCH_MISSING_OR_LIMIT")
    resolved = {}
    intervals = ()
    boxes = () if service_sets is not None else None
    for ref in refs:
        uid, name = ref_identity(ref)
        if special_any(index, uid, name):
            if len(refs) != 1:
                raise LayerProofError("LAYER_MIXED_ANY_UNVERIFIED")
            return ANY
        item = resolve_index(index, uid, name)
        if item is None or item.blockers:
            raise LayerProofError("LAYER_MATCH_REFERENCE_UNRESOLVED")
        # A mismatched UID/name must not become an alias.
        if uid and name and getattr(item, "source_name", None) != name:
            raise LayerProofError("LAYER_MATCH_REFERENCE_UNRESOLVED")
        resolved[item.key] = ref
        if static_sets is not None:
            try:
                part = static_sets.resolve(static_sets._reference(ref))
                static_sets._spend(len(intervals) + len(part))
                intervals = merge_intervals((*intervals, *part))
            except StaticAddressError as exc:
                raise LayerProofError("LAYER_STATIC_IPV4_MATCH_UNVERIFIED") from exc
        if boxes is not None:
            part = service_sets.resolve(ref)
            boxes = (*boxes, *part) if part and len(boxes) + len(part) <= 64 else None
    return Operand(frozenset(resolved), tuple(resolved.values()), intervals if static_sets is not None else None, boxes)


def intersect(left, right):
    if left.keys is None:
        return right
    if right.keys is None:
        return left
    if left.keys <= right.keys:
        return left
    if right.keys <= left.keys:
        return right
    if left.intervals is not None and right.intervals is not None:
        # Compare exact IPv4 unions; retain an existing operand only if its
        # domain is contained by the other. Do not generate arbitrary ranges.
        try:
            if not any(a <= d and c <= b for a,b in left.intervals for c,d in right.intervals):
                return None
            if not subtract_intervals(left.intervals, right.intervals):
                return left
            if not subtract_intervals(right.intervals, left.intervals):
                return right
        except StaticAddressError as exc:
            raise LayerProofError("LAYER_PARTIAL_INTERSECTION_REQUIRES_EXACT_SET_PROOF") from exc
    if left.service_boxes is not None and right.service_boxes is not None:
        relation = relationship(left.service_boxes, right.service_boxes)
        if relation == 'disjoint':
            return None
        if relation == 'left':
            return left
        if relation == 'right':
            return right
    # Distinct names do NOT prove disjoint packet domains. No guessing.
    raise LayerProofError("LAYER_PARTIAL_INTERSECTION_REQUIRES_EXACT_SET_PROOF")


def _action(rule):
    _, name = ref_identity(rule.action)
    return (name or "").strip().lower()


def _eligible_rule(rule, inline_parent=False):
    if rule.enabled is not True or not getattr(rule, "uid", None):
        return False
    if any(getattr(rule, field, None) for field in (
            "action_settings", "content",
            "services_and_applications", "vpn", "time", "source_negate",
            "destination_negate", "service_negate", "content_negate")):
        return False
    if (getattr(rule, "raw_extra", {}) or {}).keys() - {"domain_metadata", "meta-info", "icon", "read-only"}:
        return False
    _, track = ref_identity(rule.track)
    # Multiple per-layer log actions cannot in general be flattened into one.
    if (track or "").strip().lower() not in {"none", "no log"}:
        return False
    if isinstance(rule.track, dict) and set(rule.track) - {"uid", "name", "type"}:
        return False
    if getattr(rule.track, "model_extra", None):
        return False
    return (_action(rule) in {"inline layer", "apply layer"} if inline_parent else
            not getattr(rule, "inline_layer", None) and _action(rule) in {"accept", "drop"})


def flatten_ordered_layers(scoped, objects, services):
    """Return synthetic flat rules or raise, without mutating source objects.

    Preconditions (gateway, explicit Drop cleanups and complete scope) are
    independently checked by the source-evidence gate. No NAT is supported.
    """
    if scoped.traffic_blockers or any(row.enabled is not False for row in scoped.nat_rules):
        raise LayerProofError("LAYER_SCOPE_OR_NAT_UNVERIFIED")
    if not special_any(objects, None, "Any") or not special_any(services, None, "Any"):
        raise LayerProofError("LAYER_CLEANUP_ANY_AMBIGUOUS")
    static_sets = StaticAddressSets(scoped)
    service_sets = LayerServiceSets(scoped)
    layers = scoped.access_layers
    links = dict(getattr(scoped, "inline_links", ()))
    if not (len(layers) == 1 and links or 2 <= len(layers) <= 3 and not links) or any(not layer.uid for layer in layers):
        raise LayerProofError("LAYER_COUNT_OR_IDENTITY_UNSUPPORTED")
    if len({layer.uid for layer in layers}) != len(layers):
        raise LayerProofError("LAYER_IDENTITY_AMBIGUOUS")
    tables = {layer.uid: [] for layer in layers}
    tables.update({child: [] for child in links.values()})
    if len(tables) != len(layers) + len(links):
        raise LayerProofError('INLINE_LAYER_SHARED_OR_CYCLIC')
    active_rules = [row for row in scoped.access_rules if row.enabled is not False]
    if len(active_rules) > 128:
        raise LayerProofError("LAYER_SOURCE_RULE_LIMIT")
    for row in active_rules:
        if not _eligible_rule(row, row.uid in links):
            raise LayerProofError("LAYER_RULE_SEMANTICS_UNSUPPORTED")
        matches = [layer.uid for layer in layers
                   if (row.layer_uid == layer.uid and (not row.layer or row.layer == layer.name))
                   or (not row.layer_uid and row.layer and row.layer == layer.name)]
        if links and row.layer_uid in links.values():
            matches = [row.layer_uid]
        if len(matches) != 1:
            raise LayerProofError("LAYER_RULE_MEMBERSHIP_UNVERIFIED")
        tables[matches[0]].append(row)
    if links and (set(links) != {row.uid for row in tables[layers[0].uid] if getattr(row, "inline_layer", None)}
                  or any(row.uid in links or getattr(row, "inline_layer", None)
                         for child in links.values() for row in tables[child])):
        raise LayerProofError("INLINE_LAYER_PARENT_UNVERIFIED")
    compiled = {}
    for layer_uid, table in tables.items():
        order = [row.rule_number for row in table]
        if not table or any(type(n) is not int or n <= 0 for n in order) or len(set(order)) != len(order):
            raise LayerProofError("LAYER_RULE_ORDER_UNVERIFIED")
        compiled[layer_uid] = tuple((row, tuple(resolve_operand(getattr(row, field), index, sets, svc_sets)
            for field, index, sets, svc_sets in (("source", objects, static_sets, None), ("destination", objects, static_sets, None),
                                      ("service", services, None, service_sets))))
            for row in sorted(table, key=lambda row: row.rule_number))
    result = []
    work = 0

    def emit(match, action, provenance):
        if len(result) >= MAX_RULES:
            raise LayerProofError("LAYER_EXPANSION_LIMIT")
        n = len(result) + 1
        result.append(SimpleNamespace(uid=f"cp-ordered-layer-{n}", name=f"layer-branch-{n}",
            rule_number=n, order=n, enabled=True, source=list(match[0].refs),
            destination=list(match[1].refs), service=list(match[2].refs), action=action,
            track="None", comments="Ordered source rules: " + " / ".join(provenance)))

    def visit(layer_uid, level, prefix, provenance):
        nonlocal work
        for row, match in compiled[layer_uid]:
            work += 1
            if work > MAX_WORK:
                raise LayerProofError("LAYER_EXPANSION_WORK_LIMIT")
            # Check inexpensive/disjoint predicates first; charge worst-case
            # interval comparisons so large groups cannot exhaust the planner.
            narrowed = []
            for a, b in zip(prefix, match):
                work += max(1, len(a.intervals or ()) * len(b.intervals or ()),
                            len(a.service_boxes or ()) * len(b.service_boxes or ()))
                if work > MAX_WORK:
                    raise LayerProofError("LAYER_EXPANSION_WORK_LIMIT")
                part = intersect(a, b)
                if part is None:
                    break
                narrowed.append(part)
            if len(narrowed) != 3:
                continue
            narrowed = tuple(narrowed)
            trail = (*provenance, row.uid)
            if row.uid in links:
                visit(links[row.uid], level, narrowed, trail)
            elif _action(row) == "drop":
                emit(narrowed, "Drop", trail)
            elif level + 1 == len(layers):
                emit(narrowed, "Accept", trail)
            else:
                visit(layers[level + 1].uid, level + 1, narrowed, trail)
        # Explicit per-parent fallback is essential: matching an earlier
        # Accept in an earlier layer may still result in Drop in a later one.
        emit(prefix, "Drop", (*provenance, f"{layer_uid}:cleanup"))

    visit(layers[0].uid, 0, (ANY, ANY, ANY), ())
    return tuple(result)


def bind_ipv4_wildcard(rules, uid):
    """Replace only synthetic IPv4 address wildcards, not service Any."""
    for rule in rules:
        for field in ("source", "destination"):
            if getattr(rule, field) == ["Any"]:
                setattr(rule, field, [{"uid": uid}])
