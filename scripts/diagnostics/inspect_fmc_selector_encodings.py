"""Opt-in, value-free selector encoding inventory for one archived revision."""
import argparse
from collections import Counter, defaultdict
import json
import re

from fwmigrate.collection.cisco_ftd.fmc.backup.archive import index_backup
from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import selected_deployment_database
from fwmigrate.vendors.cisco_ftd.fmc.backup.selector_literals import (
    decode_selector_literal, selector_literal_shapes,
)
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.adapter import _id, _read_snapshot
from fwmigrate.vendors.cisco_ftd.fmc.backup.snapshot.config import _ACP_SELECTORS


def encoding_matrix(root):
    objects = defaultdict(list)
    for node in root.iter("vms-object"):
        if _id(node.get("id")):
            objects[node.get("id"), node.findtext("type")].append(node)
    shapes = selector_literal_shapes(objects)
    counts, unique = Counter(), defaultdict(set)
    for node in root.iter("vms-policy"):
        if node.findtext("type") not in {"UnifiedNGFWRule", "UnifiedNGFWDefaultAction"}:
            continue
        for path in (*_ACP_SELECTORS, "condition/applications"):
            for child in node.findall(path)[:256]:
                value = child.text or ""
                if _id(value) and path != "condition/applications":
                    continue
                decoded = decode_selector_literal(path, value, shapes) if not len(child) else None
                if decoded and decoded.get("literal"):
                    shape = {"FQDN": "FQDN", "Host": "IP_HOST", "Network": "IP_PREFIX",
                             "Service": "PROTOCOL_PORT"}[decoded["literal"]["type"]]
                elif len(value) > 256:
                    shape = "OPAQUE"
                elif re.fullmatch(r"[A-Za-z]\|[0-9]{1,24}", value):
                    shape = "COMPACT_TYPE_ID"
                elif re.fullmatch(r"-?[0-9]{1,24}", value):
                    shape = "NUMERIC_CODE"
                else:
                    shape = "UNRECOGNIZED"
                key = path, shape, decoded["status"] if decoded else "UNVERIFIED"
                counts[key] += 1
                unique[key].add(value)
    return [{"field": path, "shape": shape, "status": status, "occurrences": count,
             "unique_encodings": len(unique[path, shape, status])}
            for (path, shape, status), count in sorted(counts.items())]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--device", required=True, help="Archive group ID")
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    catalog = index_backup(args.archive)
    with selected_deployment_database(args.archive, catalog, args.device, args.revision,
                                      include_snapshot=True) as (_, __, ___, snapshot):
        if snapshot is None:
            parser.error("Selected revision has no readable snapshot")
        print(json.dumps(encoding_matrix(_read_snapshot(snapshot)), indent=2))


if __name__ == "__main__":
    main()
