"""Compare archived access-rule fields with a supplied FMC REST bundle."""
from collections import Counter, defaultdict
import json
from pathlib import Path
from uuid import UUID

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.vendors.cisco_ftd.fmc.rest.adapter import CiscoFMCBundleParser, FMC_BUNDLE_FORMAT

_MAX_BUNDLE_BYTES = 64 * 1024**2
_SELECTORS = {
    "source_zones": "sourceZones", "destination_zones": "destZones",
    "source_networks": "sourceNetworks", "destination_networks": "destNetworks",
    "source_ports": "sourcePorts", "destination_ports": "services",
}
_REST_SELECTORS = {**_SELECTORS, "destination_zones": "destinationZones",
                   "destination_networks": "destinationNetworks", "destination_ports": "destinationPorts"}


def _id(value):
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value))
    except ValueError:
        return None


def _selector_value(rule, field, *, archived):
    source_key = (_SELECTORS if archived else _REST_SELECTORS)[field]
    if archived:
        if source_key in rule.raw_extra.get("backup_unverified_condition_fields", ()):
            return None
        state = rule.raw_extra.get("backup_selector_states", {}).get(source_key)
    else:
        raw = rule.raw_extra
        if source_key not in raw:
            return None
        value = raw[source_key]
        if isinstance(value, dict) and (set(value) - {"objects", "literals"} or any(
            not isinstance(entries, list) for entries in value.values()
        )):
            return None
        state = ("NULL" if value is None else "EMPTY" if value == [] or value == {} or
                 isinstance(value, dict) and all(v in (None, [], {}) for v in value.values()) else "PRESENT")
    if state == "EMPTY":
        return ()
    if state != "PRESENT":
        return None
    refs = getattr(rule, field, None)
    if not refs:
        return None
    values = []
    for ref in refs:
        if ref.source_id:
            if not (ident := _id(ref.source_id)):
                return None
            values.append(("id", ident))
        elif ref.value is not None and isinstance(ref.value, (str, dict)):
            values.append(("literal", json.dumps(ref.value, sort_keys=True, ensure_ascii=False)))
        else:
            return None
    return tuple(sorted(values))


def compare_backup_reference(config, reference):
    """Compare explicit fields by policy and rule UUID. Results are candidates only."""
    archived = defaultdict(list)
    supplied = defaultdict(list)
    policy_ids = []
    accounting = {}
    for label, target, policies in (("archive", archived, config.access_control_policies),
                                    ("reference", supplied, reference.access_control_policies)):
        identities = Counter()
        missing = Counter()
        for policy in policies:
            if not (policy_id := _id(policy.source_id)):
                missing["policies_without_uuid"] += 1
                continue
            identities[policy_id] += 1
            if policy.rules is None:
                missing["policies_without_rule_collection"] += 1
            for rule in policy.rules or ():
                if rule_id := _id(rule.source_id):
                    target[(policy_id, rule_id)].append((policy, rule))
                else:
                    missing["rules_without_uuid"] += 1
        policy_ids.append(identities)
        accounting[label] = dict(missing)
    counts = Counter()
    fields = {name: Counter() for name in ("action", "enabled", *_SELECTORS)}
    for key, rules in archived.items():
        other = supplied.get(key, ())
        if len(rules) != 1 or len(other) > 1 or any(ids[key[0]] > 1 for ids in policy_ids):
            counts["AMBIGUOUS_ID"] += 1
            continue
        if not other:
            counts["REFERENCE_NOT_OBSERVED"] += 1
            continue
        (left_policy, left), (right_policy, right) = rules[0], other[0]
        left_domain = _id(left.domain_id) or _id(left_policy.domain_id)
        right_domain = _id(right.domain_id) or _id(right_policy.domain_id)
        if left_domain and right_domain and left_domain != right_domain:
            counts["DOMAIN_MISMATCH"] += 1
            continue
        counts["ID_MATCH_CANDIDATE"] += 1
        counts["DOMAIN_MATCH" if left_domain and right_domain else "DOMAIN_UNVERIFIED"] += 1
        for field, outcomes in fields.items():
            if field in {"action", "enabled"}:
                a, b = getattr(left, field), getattr(right, field)
                if field not in left.explicit_fields or field not in right.explicit_fields:
                    a = b = None
                if field == "action":
                    a, b = (a.casefold(), b.casefold()) if isinstance(a, str) and isinstance(b, str) else (None, None)
                elif type(a) is not bool or type(b) is not bool:
                    a = b = None
            else:
                a = _selector_value(left, field, archived=True)
                b = _selector_value(right, field, archived=False)
            outcomes["NOT_COMPARABLE" if a is None or b is None else
                     "SAME_PROJECTION" if a == b else "DIFFERENT_PROJECTION"] += 1
    counts["REFERENCE_ONLY_IDS"] = len(supplied.keys() - archived.keys())
    return {"status": "COMPARISON_ONLY", "semantic_acceptance": "NOT_VERIFIED",
            "snapshot_alignment": "UNVERIFIED", "rule_ids": dict(counts),
            "identity_accounting": accounting,
            "fields": {field: dict(outcomes) for field, outcomes in fields.items()}}


def load_reference_bundle(path):
    """Read a bounded local bundle. Never contact an FMC or return raw source data."""
    try:
        with Path(path).open("rb") as handle:
            raw = handle.read(_MAX_BUNDLE_BYTES + 1)
        if len(raw) > _MAX_BUNDLE_BYTES:
            raise ValueError
        payload = json.loads(raw)
        if not isinstance(payload, dict) or payload.get("format") != FMC_BUNDLE_FORMAT or not isinstance(
            payload.get("access_policies"), (list, dict)
        ):
            raise ValueError
        return CiscoFMCBundleParser("", payload=payload).parse_source()
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise CollectionError("FMC reference bundle is unreadable, oversized or unsupported.") from None
