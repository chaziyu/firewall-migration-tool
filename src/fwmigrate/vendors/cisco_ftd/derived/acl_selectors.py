"""Read-only cross-source selector evidence for archived access rules."""
from collections import defaultdict
from ipaddress import ip_network

_FIELDS = {
    "sourceNetworks": "condition/sources",
    "destNetworks": "condition/destinations",
    "sourcePorts": "condition/source-ports",
    "services": "condition/destination-ports",
    "sourceZones": "from-zones",
    "destZones": "to-zones",
    "apps": "condition/applications",
    "urls": "condition/urls",
}

_NETWORK_FIELDS = {"sourceNetworks": "source_networks", "destNetworks": "destination_networks"}


def _network(value):
    if not isinstance(value, str) or len(value) > 49:
        return None
    try:
        return str(ip_network(value, strict=False))
    except ValueError:
        return None


def _literal_comparison(rule, field, binding, addresses):
    literals = [entry.get("literal", {}) for entry in (binding or {}).get("entries", ())
                if entry.get("literal", {}).get("type") in {"Host", "Network"}]
    if not literals:
        return None
    candidates = defaultdict(list)
    for ref in getattr(rule, field, None) or ():
        matches = [item for item in addresses.get((rule.source_context, ref.source_id), ())
                   if not (rule.domain_id and item.domain_id and rule.domain_id != item.domain_id)]
        if len(matches) == 1 and (value := _network(matches[0].value)):
            candidates[value].append(ref.source_id)
    return [{"status": "AMBIGUOUS" if len(matches := candidates.get(_network(literal.get("value")), ())) > 1
             else "VALUE_CANDIDATE" if matches else "NO_DIRECT_VALUE_MATCH", "reference_ids": list(matches)}
            for literal in literals]


def attach_acl_selector_evidence(config, evidence):
    """Attach candidates only for unique numeric rule IDs in this revision."""
    context = f"archive:{config.source_metadata.get('archive_id')}/revision:{config.source_metadata.get('revision')}"
    candidates = defaultdict(list)
    addresses = defaultdict(list)
    for item in getattr(config, "network_addresses", ()):
        if item.source_plane == "fmc-backup" and item.source_id:
            addresses[item.source_context, item.source_id].append(item)
    for item in config.native_resources:
        if (item.source_plane == "fmc-backup-vms" and item.source_context == context + "/vms"
                and item.source_attributes.get("resource_type") == "VMSAccessControlRule"
                and item.source_id and item.source_id.isascii() and item.source_id.isdigit()
                and len(item.source_id) <= 24):
            candidates[int(item.source_id)].append(item)

    for policy in config.access_control_policies:
        for rule in policy.rules or ():
            identifier = rule.source_attributes.get("native_rule_id")
            row = evidence.get(identifier)
            if (type(identifier) is not int or not row or row.get("owner_kind") != "acp"
                    or rule.source_plane != "fmc-backup" or rule.source_context != context):
                continue
            matches = candidates.get(identifier, ())
            if len(matches) != 1:
                row["vms_selector_evidence"] = {
                    "status": "AMBIGUOUS" if matches else "NOT_OBSERVED",
                }
                continue
            item = matches[0]
            if item.source_attributes.get("native_type") != "UnifiedNGFWRule":
                row["vms_selector_evidence"] = {"status": "TYPE_UNVERIFIED"}
                continue
            states = rule.raw_extra.get("backup_selector_states", {})
            bindings = item.raw_extra.get("native_bindings", {})
            fields = {}
            for key, path in _FIELDS.items():
                binding = bindings.get(path)
                fields[key] = {
                    "deployment_state": states.get(key, "UNVERIFIED"),
                    "vms_state": "OBSERVED" if binding is not None else "NOT_OBSERVED",
                }
                if binding is not None:
                    fields[key]["vms_binding"] = binding
                if key in _NETWORK_FIELDS and (comparison := _literal_comparison(
                        rule, _NETWORK_FIELDS[key], binding, addresses)):
                    fields[key]["literal_comparison"] = comparison
            row["vms_selector_evidence"] = {
                "status": "ID_CANDIDATE",
                "source_id": item.source_id,
                "source_context": item.source_context,
                "fields": fields,
                "effective_conditions_verified": False,
            }
