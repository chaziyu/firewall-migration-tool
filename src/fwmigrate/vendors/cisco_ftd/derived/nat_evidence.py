"""Compare explicit NAT operands without merging or establishing rule order."""
from collections import defaultdict
from ipaddress import ip_network

_FIELDS = ("original_source", "translated_source", "original_destination", "translated_destination")
_VMS_FIELDS = ("src-orig-network-bB", "src-trans-network-bB", "dest-orig-network-bB", "dest-trans-network-bB")


def _network(value):
    if not isinstance(value, str) or len(value) > 80:
        return None
    try:
        return str(ip_network(value, strict=False))
    except ValueError:
        return None


def _vms_operand(binding):
    if not isinstance(binding, dict) or binding.get("status") != "RESOLVED":
        return None
    networks = binding.get("networks", ())
    if len(networks) != 1:
        return None
    entry = networks[0]
    address, mask = entry.get("address"), entry.get("mask")
    return _network(f"{address}/{mask}" if address and mask else address)


def _scope_key(item):
    scope = item.source_scope
    context = scope.source_context
    if context is None and (scope.archive_id or scope.revision):
        context = f"archive:{scope.archive_id}/revision:{scope.revision}"
    return context, scope.domain_id, scope.device_id, scope.ownership


def _device_scope_matches(owner_scope, target_scope):
    if owner_scope[0] != target_scope[0] or owner_scope[1] != target_scope[1]:
        return False
    owner_device, target_device = owner_scope[2], target_scope[2]
    if owner_device and target_device:
        return owner_device == target_device
    if owner_device:
        return target_scope[3] in {"domain", "global"}
    if target_device:
        return owner_scope[3] in {"domain", "global"}
    return True


def build_nat_evidence(config):
    if config.source_plane != "fmc-backup":
        return {}
    objects_by_id = defaultdict(list)
    objects_by_name = defaultdict(list)
    for item in config.network_addresses:
        if item.source_plane == "fmc-backup-lina" and (item.source_id or item.name):
            context, domain, device, owner = _scope_key(item)
            scoped_item = (item, (context, domain, device, owner))
            if item.source_id:
                objects_by_id[context, domain, item.source_id].append(scoped_item)
            if item.name:
                objects_by_name[context, domain, item.name].append(scoped_item)

    def lina_operand(ref, owner):
        if ref is None:
            return None
        if ref.source_type == "lina-literal":
            return _network(ref.value)
        owner_scope = _scope_key(owner)
        index = objects_by_id if ref.source_id else objects_by_name
        identity = ref.source_id or ref.name
        matches = [item for item, item_scope in index.get((owner_scope[0], owner_scope[1], identity), ())
                   if _device_scope_matches(owner_scope, item_scope)]
        return _network(matches[0].value) if len(matches) == 1 else None

    rows = {"vms": {}, "lina": {}}
    indexes = {"vms": defaultdict(list), "lina": defaultdict(list)}
    for policy in config.nat_policies:
        for rule in policy.unclassified_manual_rules or ():
            if rule.source_plane != "fmc-backup-vms" or not rule.source_id:
                continue
            bindings = rule.raw_extra.get("bindings", {})
            key = tuple(_vms_operand(bindings.get(field)) for field in _VMS_FIELDS)
            if all(key):
                indexes["vms"][key].append(rule.source_id)
            else:
                states = rule.raw_extra.get("operand_states", {})
                rows["vms"][rule.source_id] = {"status": "OPERANDS_UNVERIFIED", "unverified_fields": {
                    field: states.get(native, "UNVERIFIED_LITERAL") for field, native, value in zip(_FIELDS, _VMS_FIELDS, key)
                    if value is None}}
        for collection in (policy.manual_rules_before_auto, policy.manual_rules_after_auto):
            for rule in collection or ():
                line = rule.source_attributes.get("source_line_number")
                if rule.source_plane != "fmc-backup-lina" or line is None:
                    continue
                key = tuple(lina_operand(getattr(rule, field, None), rule) for field in _FIELDS)
                if all(key):
                    indexes["lina"][key].append(line)
                else:
                    rows["lina"][line] = {"status": "OPERANDS_UNVERIFIED", "unverified_fields": {
                        field: "ABSENT_OR_UNRESOLVED" for field, value in zip(_FIELDS, key) if value is None}}
        for rule in policy.auto_rules or ():
            line = rule.source_attributes.get("source_line_number")
            if rule.source_plane != "fmc-backup-lina" or line is None:
                continue
            # Object NAT has no explicit twice-NAT destination pair. Keep it
            # visible without treating omitted operands as identity or Any.
            rows["lina"][line] = {
                "status": "AUTO_SECTION_UNVERIFIED",
                "source_pair_observed": {
                    "original": lina_operand(rule.original_network, rule) is not None,
                    "translated": lina_operand(rule.translated_network, rule) is not None,
                },
                "scope_verified": False, "translation_verified": False, "order_verified": False,
            }
    for key in indexes["vms"].keys() | indexes["lina"].keys():
        left, right = indexes["vms"].get(key, ()), indexes["lina"].get(key, ())
        status = ("AMBIGUOUS_OPERANDS" if len(left) > 1 or len(right) > 1 else
                  "OPERAND_CANDIDATE" if left and right else "NO_OPERAND_MATCH")
        for side, own, other in (("vms", left, right), ("lina", right, left)):
            for identifier in own:
                rows[side][identifier] = {"status": status, "other_candidates": list(other),
                    "scope_verified": False, "translation_verified": False, "order_verified": False}
    return rows
