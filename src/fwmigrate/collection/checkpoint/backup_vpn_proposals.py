"""Bounded source evidence for Check Point community proposal references."""

from collections import defaultdict
import re

from fwmigrate.collection.contracts import CollectionError

_UID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_MAX_METHOD_REFERENCES = 2048
_METHODS = (
    ("ct_multiple_key_exchanges_ake1_methods_data", "ake1methods"),
    ("ct_multiple_key_exchanges_ke_methods_data", "kemethods"),
)
_PHASES = (
    ("ike_p1", "ike_p1_use_multiple_key_exchanges", "ike_p1_multiple_key_exchanges"),
    ("ike_p2", "ike_p2_use_multiple_key_exchanges", "ike_p2_pfs_multiple_key_exchanges"),
)


def build_exchange_index(active, resolve_ref):
    """Index explicit exchange identities and their owned method links."""
    exchanges = defaultdict(list)
    owners = defaultdict(list)
    for row in active.get("multiplekeyexchanges_data", ()):
        domain, uid = row.get("domainid"), row.get("objid")
        if not domain or not isinstance(uid, str) or not _UID.fullmatch(uid):
            continue
        entry = {"uid": uid, "domain_uid": domain, "methods": {}}
        owners[(domain, uid)].append(entry)
        for alias in {uid, row.get("checkpointobjid")}:
            if isinstance(alias, str) and _UID.fullmatch(alias):
                exchanges[alias.lower()].append(entry)

    count = 0
    for table, field in _METHODS:
        for link in active.get(table, ()):
            domain, owner, target = link.get("domainid"), link.get("owner_id"), link.get(field)
            matches = owners.get((domain, owner), ())
            if len(matches) != 1 or not isinstance(target, str) or not _UID.fullmatch(target):
                continue
            methods = matches[0]["methods"].setdefault(field, [])
            if len(methods) >= _MAX_METHOD_REFERENCES or count >= 100_000:
                raise CollectionError("Check Point key-exchange references exceed the record limit.")
            methods.append({"source_uid": target, "reference": resolve_ref(target, domain)})
            count += 1
    return exchanges


def community_exchange_evidence(fw, domain, exchanges, shared_domains, extract_refs, flag):
    """Keep phase references distinct and resolve only unique visible exchanges."""
    result = {}
    for phase, flag_field, ref_field in _PHASES:
        settings = fw.get(phase)
        if not isinstance(settings, dict):
            continue
        entry = {}
        use_multiple = flag(settings.get(flag_field))
        if use_multiple is not None:
            entry["use_multiple"] = use_multiple
        refs = extract_refs(settings.get(ref_field))
        if len(refs) == 1 and isinstance(refs[0].get("uid"), str) and _UID.fullmatch(refs[0]["uid"]):
            uid = refs[0]["uid"].lower()
            candidates = exchanges.get(uid, ())
            local = [item for item in candidates if item["domain_uid"] == domain]
            visible = local if local else [item for item in candidates if item["domain_uid"] in shared_domains]
            entry["reference_uid"] = uid
            entry["semantics"] = "source-reference-unverified"
            if len(visible) == 1:
                entry["exchange_candidate"] = visible[0]
        if entry:
            result[phase] = entry
    return result
