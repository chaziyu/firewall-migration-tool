"""Explicit, bounded UUID fields used to cross-check archived revision maps."""
from collections import Counter, defaultdict

from .metadata import canonical_uuid


def _ids(value):
    if isinstance(value, list):
        for item in value[:4096]:
            if uid := canonical_uuid(item):
                yield uid
    elif uid := canonical_uuid(value):
        yield uid


def _selectors(data):
    for key in ("sourceNetworks", "destNetworks", "sourceZones", "destZones", "sourcePorts", "services",
                "sourceDynamicObjects", "destDynamicObjects", "users", "vlanTags"):
        value = data.get(key)
        if isinstance(value, dict):
            value = value.get("objects")
            path = key + ".objects[]"
        else:
            path = key + "[]"
        for uid in _ids(value):
            yield uid, path
    for key in ("ipsPolicy", "snort3IpsPolicy", "filePolicy", "varset", "timeRange"):
        for uid in _ids(data.get(key)):
            yield uid, key
    urls = data.get("urls")
    if isinstance(urls, dict):
        for key in ("objects", "lists"):
            for uid in _ids(urls.get(key)):
                yield uid, "urls." + key + "[]"
        categories = urls.get("categories")
        if isinstance(categories, list):
            for entry in categories[:4096]:
                if isinstance(entry, dict) and (uid := canonical_uuid(entry.get("category"))):
                    yield uid, "urls.categories[].category"


def _policy_fields(data):
    for key in ("basePolicy", "prefilterPolicy", "networkAnalysisPolicy", "decryptionPolicy", "dnsPolicy",
                "identityPolicy"):
        for uid in _ids(data.get(key)):
            yield uid, key
    advanced = data.get("advanced")
    if isinstance(advanced, dict):
        for key in ("prefilterPolicy", "identityPolicy"):
            for uid in _ids(advanced.get(key)):
                yield uid, "advanced." + key
        for key, fields in (("intrusionDefaults", ("ipsPolicy", "varset")), ("networkAnalysis", ("default_nap",))):
            nested = advanced.get(key)
            if isinstance(nested, dict):
                for field in fields:
                    for uid in _ids(nested.get(field)):
                        yield uid, "advanced." + key + "." + field
    logging = data.get("logging")
    if isinstance(logging, dict):
        for uid in _ids(logging.get("syslogServer")):
            yield uid, "logging.syslogServer"
    si = data.get("securityIntelligence")
    if isinstance(si, dict):
        for uid in _ids(si.get("dnsPolicy")):
            yield uid, "securityIntelligence.dnsPolicy"
        for key in ("networkBlacklist", "networkWhitelist", "urlBlacklist", "urlWhitelist", "pseudoRules"):
            value = si.get(key)
            if isinstance(value, dict):
                value = value.get("list")
                path = "securityIntelligence." + key + ".list[].uuid"
            else:
                path = "securityIntelligence." + key + "[].uuid"
            if isinstance(value, list):
                for item in value[:4096]:
                    if isinstance(item, dict) and (uid := canonical_uuid(item.get("uuid"))):
                        yield uid, path


class NativeLinkCandidates:
    """Retain source paths only. A map match is still required for corroboration."""

    def __init__(self):
        self.owner_counts = Counter()
        self.direct = defaultdict(set)
        self.policy_rules = defaultdict(list)
        self.rule_fields = defaultdict(list)

    def observe(self, kind, data, owner):
        if not owner:
            return
        self.owner_counts[owner] += 1
        if kind in {"NetworkObject", "ServiceObject", "URLObject"}:
            for target in _ids(data.get("refUuids")):
                self.direct[owner, target].add("refUuids[]")
        elif kind in {"FirewallPolicy", "PrefilterPolicy"}:
            if kind == "FirewallPolicy":
                for target, path in _policy_fields(data):
                    self.direct[owner, target].add(path)
            rule_kind = "FirewallRule" if kind == "FirewallPolicy" else "PrefilterRule"
            sections = data.get("ruleSets")
            if isinstance(sections, list):
                for section in sections[:4096]:
                    if isinstance(section, dict):
                        for rule in _ids(section.get("rules")):
                            self.direct[owner, rule].add("ruleSets[].rules[]")
                            self.policy_rules[owner].append((rule, rule_kind))
        elif kind in {"FirewallRule", "PrefilterRule"}:
            fields = list(_selectors(data))
            self.rule_fields[owner].append((kind, fields))
            for target, path in fields:
                self.direct[owner, target].add(path)

    def paths(self):
        result = defaultdict(set, {edge: set(paths) for edge, paths in self.direct.items()
                                   if self.owner_counts[edge[0]] == 1})
        for policy, rules in self.policy_rules.items():
            if self.owner_counts[policy] != 1:
                continue
            for rule, kind in rules:
                fields = self.rule_fields.get(rule, ())
                # Duplicate rule definitions cannot establish a unique path.
                if len(fields) == 1 and fields[0][0] == kind and self.owner_counts[rule] == 1:
                    for target, path in fields[0][1]:
                        result[policy, target].add("ruleSets[].rules[] -> " + kind + "." + path)
        return result
