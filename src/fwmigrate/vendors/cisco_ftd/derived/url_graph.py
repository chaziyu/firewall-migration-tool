"""Scoped URL group links for the archived deployment plane."""
from collections import defaultdict

from ..model import CiscoFTDReference
from ..relationships.references import FTDReferenceKind
from .snapshot_graph import _ancestors, _components


def build_url_group_graph(config, resolver):
    if config.source_plane != "fmc-backup":
        return {}
    resources = [item for item in config.native_resources
                 if item.source_attributes.get("resource_type") == "URLObject"
                 and item.source_plane == "fmc-backup"]
    groups = {id(item): item for item in resources if item.raw_extra.get("is_group") is True}
    edges = {key: set() for key in groups}
    reverse = defaultdict(set)
    results, partial = {}, set()
    for item in resources:
        key = id(item)
        data = item.raw_extra
        flag, members = data.get("is_group"), data.get("member_ids")
        if flag is not True:
            results[key] = {"status": "LEAF" if flag is False and not members
                            and data.get("unverified_member_count") == 0 else "UNVERIFIED_GROUP"}
            continue
        own, unavailable = resolver._lookup(
            item, CiscoFTDReference(source_id=item.source_id), (FTDReferenceKind.URL_OBJECT,))
        if not item.source_id or len(own) != 1 or unavailable:
            partial.add(key)
            results[key] = {"status": "AMBIGUOUS_ID"}
            continue
        links = []
        for uid in members or ():
            matches, missing = resolver._lookup(
                item, CiscoFTDReference(source_id=uid), (FTDReferenceKind.URL_OBJECT,))
            status = "AMBIGUOUS" if len(matches) > 1 or missing else "UNRESOLVED"
            target = matches[0][1] if len(matches) == 1 and not missing else None
            if target is not None:
                status = "RESOLVED"
                if id(target) in groups:
                    edges[key].add(id(target))
                    reverse[id(target)].add(key)
                elif (target.raw_extra.get("is_group") is not False
                      or not target.raw_extra.get("entries_complete") or not target.raw_extra.get("entries")):
                    partial.add(key)
            else:
                partial.add(key)
            links.append({"source_id": uid, "status": status})
        if (members is None or data.get("unverified_member_count")
                or data.get("source_state") == "PRESENT" and not data.get("entries_complete")):
            partial.add(key)
        results[key] = {"status": "PENDING", "members": links,
                        "observed_count": data.get("member_reference_count"),
                        "unverified_count": data.get("unverified_member_count")}
    component = _components(edges, reverse)
    cyclic = {key for key, targets in edges.items()
              if any(component[key] == component[target] for target in targets)}
    reaches_cycle = _ancestors(cyclic, reverse)
    reaches_partial = _ancestors(partial, reverse)
    for key in groups:
        if results[key]["status"] == "AMBIGUOUS_ID":
            continue
        results[key]["status"] = ("CYCLE" if key in cyclic else "REACHES_CYCLE" if key in reaches_cycle
                                  else "PARTIAL" if key in reaches_partial else "OBSERVED_LINKS_RESOLVED")
    return results
