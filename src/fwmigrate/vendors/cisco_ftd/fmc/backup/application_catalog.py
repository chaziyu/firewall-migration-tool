"""Match archived application IDs to bounded revision-local catalog rows."""
from collections import Counter, defaultdict
import re

from ...model import CiscoFTDApplication
from .metadata import safe_backup_description

_ID = re.compile(r"[0-9]{1,12}")
_MAX_LINES = 20_000


def project_application_catalog(config, records):
    counts = Counter()
    catalog = defaultdict(list)
    complete = True
    for payload in records:
        counts["source_records"] += 1
        if not isinstance(payload, str):
            counts["unavailable_records"] += 1
            complete = False
            continue
        lines = payload.splitlines()
        if len(lines) > _MAX_LINES:
            counts["oversized_records"] += 1
            complete = False
            continue
        # Other ApplicationDetectors records have different column layouts.
        if not any(len(parts := line.split("\t")) in (5, 6) and _ID.fullmatch(parts[0])
                   and all(_ID.fullmatch(value) for value in parts[2:5]) for line in lines):
            counts["other_format_records"] += 1
            continue
        counts["catalog_records"] += 1
        for line in lines:
            parts = line.split("\t")
            if not parts or not _ID.fullmatch(parts[0]):
                counts["unidentified_rows"] += 1
                continue
            uid = parts[0]
            counts["observed_rows"] += 1
            if len(parts) not in (5, 6) or not all(_ID.fullmatch(v) for v in parts[2:5]):
                catalog[uid].append(None)
                counts["unverified_rows"] += 1
                continue
            name = safe_backup_description(parts[1])
            catalog[uid].append({"name": name, "codes": [int(v) for v in parts[2:5]],
                                 "extra_column_present": len(parts) == 6} if name else None)
            if not name:
                counts["unverified_rows"] += 1

    references = []
    for policy in config.access_control_policies:
        for rule in policy.rules or ():
            references.extend(rule.applications or ())
    for resource in config.native_resources:
        if resource.source_attributes.get("resource_type") == "UnassignedFirewallRule":
            references.extend(resource.raw_extra.get("rule", {}).get("applications") or ())
    emitted = set()
    for ref in references:
        value = ref.get("value") if isinstance(ref, dict) else ref.value
        if not isinstance(value, str) or not _ID.fullmatch(value):
            continue
        candidates = catalog.get(value, [])
        status = ("CATALOG_INCOMPLETE" if not complete else "AMBIGUOUS" if len(candidates) > 1 else
                  "MATCHED" if candidates and candidates[0] else
                  "UNVERIFIED_ROW" if candidates else "NOT_OBSERVED")
        counts["reference_" + status] += 1
        attrs = ref.setdefault("source_attributes", {}) if isinstance(ref, dict) else ref.source_attributes
        attrs["application_catalog_status"] = status
        if status != "MATCHED":
            continue
        entry = candidates[0]
        if isinstance(ref, dict):
            ref.update(source_id=value, name=entry["name"])
        else:
            ref.source_id, ref.name = value, entry["name"]
        if value not in emitted:
            emitted.add(value)
            config.applications.append(CiscoFTDApplication(
                name=entry["name"], source_id=value, source_plane=config.source_plane,
                source_context=f"archive:{config.source_metadata['archive_id']}/revision:{config.source_metadata['revision']}",
                source_attributes={"catalog_scope": "REVISION", "source_table": "raw_data",
                                   "native_column_codes": entry["codes"],
                                   "extra_column_present": entry["extra_column_present"]}))
    counts["referenced_definitions"] = len(emitted)
    counts["unreferenced_ids"] = len(set(catalog) - emitted)
    config.source_metadata["application_catalog_evidence"] = {
        "scope": "REVISION_NATIVE_CATALOG_CANDIDATES", "complete_read": complete, "counts": dict(counts),
        "column_semantics_verified": False,
    }
