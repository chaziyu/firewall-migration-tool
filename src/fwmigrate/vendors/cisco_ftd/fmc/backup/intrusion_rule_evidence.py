"""Bounded native intrusion rule-state evidence. State codes remain uninterpreted."""
from collections import Counter, defaultdict
import json
import re

_UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
_MAX_PDL_STATES = 16384


def _uuid(value):
    return value.lower() if isinstance(value, str) and _UUID.fullmatch(value) else None


def _code(value):
    return value if type(value) is int and -(2**31) <= value < 2**31 else None


def rule_state_evidence(kind, configs):
    if not isinstance(configs, dict):
        return None
    states = Counter()
    entries = []
    valid = 0
    for key, row in configs.items():
        if not isinstance(row, dict) or not (uid := _uuid(key)) or uid != _uuid(row.get("uuid")):
            continue
        state = _code(row.get("state"))
        if state is None:
            continue
        valid += 1
        states[str(state)] += 1
        if kind == "IntrusionPDL" and len(entries) < _MAX_PDL_STATES:
            entry = {"rule_uuid": uid, "state": state}
            for field in ("layer_status", "noalert"):
                if (number := _code(row.get(field))) is not None:
                    entry[field] = number
            if source := _uuid(row.get("state_source_id")):
                entry["state_source_id"] = source
            entries.append(entry)
    result = {"observed_count": len(configs), "valid_state_count": valid,
              "state_code_counts": dict(states), "unverified_count": len(configs) - valid}
    if kind == "IntrusionPDL":
        result.update(entries=entries, omitted_count=valid - len(entries))
    return result


def layer_reference_evidence(value):
    if not isinstance(value, dict):
        return None
    rows = []
    for key, item in list(value.items())[:4096]:
        if not isinstance(item, dict) or not (uid := _uuid(key)) or uid != _uuid(item.get("uuid")):
            continue
        row = {"uuid": uid}
        revision = item.get("revision")
        if isinstance(revision, str) and re.fullmatch(r"[0-9]{1,12}", revision):
            row["revision"] = revision
        rows.append(row)
    return {"entries": rows, "observed_count": len(value), "unverified_count": len(value) - len(rows)}


def policy_layer_evidence(data):
    """Preserve explicit policy references and their order without deriving inheritance."""
    result = {}
    if uid := _uuid(data.get("PDL_uuid")):
        result["pdl_uuid"] = uid
    ref = data.get("PDLRef")
    if isinstance(ref, dict):
        entry = {}
        if uid := _uuid(ref.get("uuid")):
            entry["uuid"] = uid
        revision = ref.get("revision")
        if isinstance(revision, str) and re.fullmatch(r"[0-9]{1,12}", revision):
            entry["revision"] = revision
        if entry:
            result["pdl_ref"] = entry
    layers = data.get("layers")
    if isinstance(layers, list):
        entries = [{"position": i, "uuid": uid} for i, value in enumerate(layers[:4096], 1)
                   if (uid := _uuid(value))]
        result["layers"] = {"entries": entries, "observed_count": len(layers),
                            "unverified_count": len(layers) - len(entries)}
    return result


def link_policy_layer_candidates(config):
    """Match explicit IDs to same-revision resources, preserving ambiguity."""
    targets = defaultdict(list)
    owners = defaultdict(list)
    for policy in config.intrusion_policies:
        if policy.source_id:
            owners[policy.source_id].append(("IntrusionPolicy", policy.domain_id, policy))
    for item in config.native_resources:
        kind = item.source_attributes.get("resource_type")
        if kind in {"IntrusionPDL", "IntrusionLayer"} and item.source_id:
            targets[kind, item.source_id].append(item.domain_id)
            owners[item.source_id].append((kind, item.domain_id, item))

    for item in config.native_resources:
        uid = item.raw_extra.get("native_owner_uuid")
        if not uid:
            continue
        candidates = [(kind, domain) for kind, domain, target in owners.get(uid, ())
                      if target is not item and (not domain or not item.domain_id or domain == item.domain_id)]
        item.raw_extra["native_owner_match"] = {
            "status": ("AMBIGUOUS" if len(candidates) > 1 else "ID_CANDIDATE" if candidates else
                       "SELF_REFERENCE" if uid == item.source_id else "NOT_OBSERVED"),
            "candidate_count": len(candidates),
            **({"candidate_type": candidates[0][0]} if len(candidates) == 1 else {}),
        }

    def match(policy, kind, uid):
        domains = targets.get((kind, uid), ())
        count = sum(not domain or not policy.domain_id or domain == policy.domain_id for domain in domains)
        return {"status": "AMBIGUOUS" if count > 1 else "ID_CANDIDATE" if count else "NOT_OBSERVED",
                "candidate_count": count}

    for policy in config.intrusion_policies:
        evidence = policy.raw_extra.get("native_layer_references", {})
        if uid := evidence.get("pdl_uuid"):
            evidence["pdl_uuid_match"] = match(policy, "IntrusionPDL", uid)
        ref = evidence.get("pdl_ref", {})
        if uid := ref.get("uuid"):
            ref["uuid_match"] = match(policy, "IntrusionPDL", uid)
        for entry in evidence.get("layers", {}).get("entries", ()):
            entry["uuid_match"] = match(policy, "IntrusionLayer", entry["uuid"])


def link_pdl_state_sources(states, layers):
    """Resolve source IDs only against this PDL's explicit layer-info entries."""
    if not states or not layers:
        return
    by_id = defaultdict(list)
    for layer in layers["entries"]:
        by_id[layer["uuid"]].append(layer)
    counts = Counter()
    for entry in states.get("entries", ()):
        candidates = by_id.get(entry.get("state_source_id"), ())
        status = ("SOURCE_UNAVAILABLE" if not entry.get("state_source_id") else
                  "AMBIGUOUS" if len(candidates) > 1 else "REFERENCE_MATCH" if candidates else "NOT_OBSERVED")
        entry["source_reference_status"] = status
        if len(candidates) == 1 and candidates[0].get("revision") is not None:
            entry["source_reference_revision"] = candidates[0]["revision"]
        counts[status] += 1
    states["source_reference_status_counts"] = dict(counts)


def add_layer_rule_candidates(config, layer_rows):
    """Compare explicit rule UUIDs within this revision without inferring inheritance."""
    targets = defaultdict(list)
    references = []
    for item in config.native_resources:
        if item.source_attributes.get("resource_type") == "IntrusionPDL":
            references.extend((item, ref) for ref in item.raw_extra.get("layer_references", {}).get("entries", ()))
            for entry in item.raw_extra.get("rule_states", {}).get("entries", ()):
                targets[entry["rule_uuid"]].append((item, entry))
    if not targets and not references:
        return
    matches = defaultdict(list)
    layer_ids = defaultdict(list)
    for _table, row_id, _kind, data in layer_rows:
        if not isinstance(data, dict):
            continue
        from .mapper import _base

        base = _base(row_id, data, _table, "revision")
        if not base or not (layer_id := base["source_id"]):
            continue
        layer_ids[layer_id].append(base["domain_id"])
        if not isinstance(data.get("rule_configs"), dict):
            continue
        for key, row in data["rule_configs"].items():
            if not isinstance(key, str) or (uid := key.lower()) not in targets or not isinstance(row, dict):
                continue
            state = _code(row.get("state"))
            if state is None or _uuid(row.get("uuid")) != uid:
                continue
            matches[uid].append((base["domain_id"], {"layer_id": layer_id, "state": state}))
    for item, ref in references:
        count = sum(not domain or not item.domain_id or domain == item.domain_id for domain in layer_ids[ref["uuid"]])
        ref["uuid_match"] = {"status": "AMBIGUOUS" if count > 1 else
                             "ID_CANDIDATE" if count else "NOT_OBSERVED", "candidate_count": count}
    for uid, entries in targets.items():
        for item, entry in entries:
            candidates = [candidate for domain, candidate in matches.get(uid, ())
                          if not domain or not item.domain_id or domain == item.domain_id]
            basis = "RULE_UUID_ONLY"
            if entry.get("source_reference_status") == "REFERENCE_MATCH":
                source = entry["state_source_id"]
                scoped = [candidate for candidate in candidates if candidate["layer_id"] == source]
                entry["other_layer_candidate_count"] = len(candidates) - len(scoped)
                candidates = scoped
                basis = "STATE_SOURCE_AND_RULE_UUID"
            if len(candidates) == 1:
                candidate = candidates[0]
                entry["layer_uuid_match"] = {**candidate, "basis": basis, "status": "SAME_CODE" if
                    candidate["state"] == entry["state"] else "DIFFERENT_CODE"}
            else:
                entry["layer_uuid_match"] = {"status": "AMBIGUOUS" if candidates else
                                             "SOURCE_LAYER_NOT_OBSERVED" if basis == "STATE_SOURCE_AND_RULE_UUID"
                                             else "NOT_OBSERVED", "basis": basis,
                                             "candidate_count": len(candidates),
                                             "candidates": candidates[:32],
                                             "omitted_count": max(0, len(candidates) - 32)}


def intrusion_rule_state_rows(config):
    for item in config.native_resources:
        if item.source_attributes.get("resource_type") != "IntrusionPDL":
            continue
        for entry in item.raw_extra.get("rule_states", {}).get("entries", ()):
            match = entry.get("layer_uuid_match", {})
            yield (item.source_id, item.name, item.source_context, entry["rule_uuid"], entry["state"],
                   entry.get("layer_status"), entry.get("state_source_id"), entry.get("noalert"),
                   match.get("status"), match.get("layer_id"), match.get("state"),
                   match.get("candidate_count", 1 if match.get("layer_id") else 0) if match else None,
                   json.dumps(match["candidates"], ensure_ascii=False) if match.get("candidates") else None,
                   entry.get("source_reference_status"), entry.get("source_reference_revision"),
                   match.get("basis"), entry.get("other_layer_candidate_count"))


LAYER_STATE_HEADERS = ("Archive ID", "Revision", "Layer UUID", "Domain UUID", "Rule UUID",
                       "Native State", "Layer Status", "Noalert Code", "State Source UUID")


def layer_state_rows(layer_rows, archive_id, revision, accounting):
    """Stream explicit layer states, retaining codes without interpreting them."""
    from .mapper import _base, _uuid as normalize_uuid

    counts = Counter()
    for table, row_id, _kind, data in layer_rows:
        counts["layer_records"] += 1
        if not isinstance(data, dict):
            counts["invalid_payloads"] += 1
            continue
        base = _base(row_id, data, table, "revision")
        if not base or not base["source_id"]:
            counts["unidentified_layers"] += 1
            continue
        configs = data.get("rule_configs")
        if not isinstance(configs, dict):
            counts["layers_without_rule_configs"] += 1
            continue
        counts["observed_rule_entries"] += len(configs)
        for key, entry in configs.items():
            uid = _uuid(key)
            if (not uid or not isinstance(entry, dict) or _uuid(entry.get("uuid")) != uid
                    or (state := _code(entry.get("state"))) is None):
                counts["unverified_rule_entries"] += 1
                continue
            for field, parse in (("layer_status", _code), ("noalert", _code), ("state_source_id", normalize_uuid)):
                if entry.get(field) is not None and parse(entry[field]) is None:
                    counts["unverified_optional_fields"] += 1
            counts["exported_rule_rows"] += 1
            yield (archive_id, revision, base["source_id"], base["domain_id"], uid, state,
                   _code(entry.get("layer_status")), _code(entry.get("noalert")),
                   normalize_uuid(entry.get("state_source_id")))
    accounting.update(counts)
