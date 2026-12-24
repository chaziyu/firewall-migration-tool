"""Bounded structural evidence from native Check Point backup members.

The native files are not a management API export. Only counts and comparisons
are retained. Names, paths, values and content digests never leave this reader.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import re
from typing import BinaryIO

from fwmigrate.collection.contracts import CollectionError

MAX_NATIVE_FILE_BYTES = 32 * 1024**2
MAX_NATIVE_TOTAL_BYTES = 512 * 1024**2
MAX_NATIVE_MEMBERS = 256
MAX_NATIVE_UIDS = 250_000
MAX_NATIVE_RULE_UIDS = 20_000
_MAX_LINE_BYTES = 64 * 1024
_CHUNK = 64 * 1024
_PATH = re.compile(r"(?:^|/)(var/opt/[^/]+/fw1/(?:conf|database)/)(.+)$")
_KINDS = {
    "objects_5_0.c": "objects",
    "objects.c": "legacy-objects",
    "rulebases_5_0.fws": "rulebases",
    "rulebase": "rulebase",
    "policy": "policy",
    "applications.c": "applications",
}
_FIELDS = (
    b"uid", b"type", b"network_objects", b"services", b"rule", b"rules",
    b"rulebases", b"source", b"destination", b"action", b"disabled",
    b"track", b"members", b"nat",
)
_FIELD = re.compile(rb"^[ \t]*:(" + b"|".join(_FIELDS) + rb")[ \t]*\(", re.I)
_UID = re.compile(
    rb'^[ \t]*:uid[ \t]*\([ \t]*"?\{?'
    rb'([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})'
    rb'\}?"?[ \t]*\)[ \t]*\r?$', re.I,
)
_UUID = re.compile(rb"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.I)
_RULE_HEADER = re.compile(rb"^:(?:rule|rule_adtr)[ \t]*\(", re.I)
_ADMIN_HEADER = re.compile(rb"^:admininfo[ \t]*\(", re.I)
_ADMIN_UID = re.compile(
    rb'^:chkpf_uid[ \t]*\([ \t]*"?\{?'
    rb'([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})'
    rb'\}?"?[ \t]*\)[ \t]*\r?


def native_member(name: str) -> tuple[str, str, str] | None:
    """Return internal archive root, directory scope and known member kind."""
    match = _PATH.search(name)
    if not match:
        return None
    prefix, relative = match.groups()
    directory, _, leaf = relative.rpartition("/")
    kind = _KINDS.get(leaf.lower())
    if not kind:
        return None
    base = name[:match.start(1)]
    scope = base + prefix + (directory + "/" if directory else "")
    return base, scope, kind


@dataclass
class _Evidence:
    digest: bytes
    fields: Counter
    uids: set[bytes] | None
    size: int
    native_syntax: bool
    rule_uids: list[bytes] | None = None


class _RuleUIDScanner:
    """Candidate direct admin UIDs under native rule blocks; no rule values retained."""

    def __init__(self, budget: int):
        self.budget = budget
        self.uids: list[bytes] | None = []
        self.rule_depth: int | None = None
        self.child_depth: int | None = None
        self.admin_depth: int | None = None
        self.admin_seen = False
        self.uid: bytes | None = None
        self.ambiguous = False

    def finish(self):
        if self.uids is not None and self.uid and not self.ambiguous:
            self.uids.append(self.uid)
            if len(self.uids) > self.budget:
                self.uids = None
        self.rule_depth = self.child_depth = self.admin_depth = None
        self.uid = None
        self.admin_seen = self.ambiguous = False

    def consume(self, line: bytes):
        if self.uids is None:
            return
        content = line.lstrip(b" \t")
        if not content.strip() or content.startswith(b"#"):
            return
        rule = _RULE_HEADER.match(content)
        if self.rule_depth is None and not rule:
            return
        depth = len(line[:len(line) - len(content)].expandtabs(8))
        if self.rule_depth is not None and depth <= self.rule_depth:
            self.finish()
        if rule:
            self.finish()
            self.rule_depth = depth
            return
        if self.rule_depth is None:
            return
        if self.admin_depth is not None and depth <= self.admin_depth:
            self.admin_depth = None
        if not content.startswith(b":"):
            return
        if self.child_depth is None or depth < self.child_depth:
            self.child_depth = depth
        if depth == self.child_depth and _ADMIN_HEADER.match(content):
            if self.admin_seen:
                self.ambiguous = True
            self.admin_seen = True
            self.admin_depth = depth
        elif self.admin_depth is not None and (match := _ADMIN_UID.fullmatch(content)):
            if self.uid is not None:
                self.ambiguous = True
            self.uid = match[1].lower()


def _read_evidence(stream: BinaryIO, size: int, uid_budget: int,
                   rule_uid_budget: int | None = None) -> _Evidence:
    digest = hashlib.sha256()
    fields: Counter = Counter()
    uids: set[bytes] = set()
    uid_complete = True
    pending = b""
    skip_line = False
    remaining = size
    native_syntax = None
    rule_scan = _RuleUIDScanner(rule_uid_budget) if rule_uid_budget is not None else None

    def consume(line):
        nonlocal uid_complete
        if rule_scan is not None:
            rule_scan.consume(line)
        if match := _FIELD.match(line):
            fields[match[1].decode("ascii").lower()] += 1
        if uid_complete and (match := _UID.fullmatch(line)):
            uids.add(match[1].lower())
            if len(uids) > uid_budget:
                uids.clear()
                uid_complete = False

    while remaining:
        chunk = stream.read(min(_CHUNK, remaining))
        if not chunk:
            raise CollectionError("Incomplete Check Point native evidence.")
        remaining -= len(chunk)
        digest.update(chunk)
        if native_syntax is None and chunk.strip():
            native_syntax = chunk.lstrip().startswith(b"(")
        lines = (pending + chunk).split(b"\n")
        pending = lines.pop()
        for line in lines:
            if skip_line:
                skip_line = False
            elif len(line) <= _MAX_LINE_BYTES:
                consume(line)
        if len(pending) > _MAX_LINE_BYTES:
            pending = b""
            skip_line = True
    if pending and not skip_line:
        consume(pending)
    if rule_scan is not None:
        rule_scan.finish()
    return _Evidence(digest.digest(), fields, uids if uid_complete else None, size, bool(native_syntax),
                     rule_scan.uids if rule_scan is not None else None)


def _recognized(kind: str, evidence: _Evidence) -> bool:
    if not evidence.native_syntax:
        return False
    markers = {
        "objects": ("network_objects", "services"),
        "legacy-objects": ("type",),
        "rulebases": ("rule", "type"),
        "rulebase": ("rules", "type"),
        "policy": ("rulebases", "type"),
        "applications": ("uid",),
    }
    return all(evidence.fields[field] for field in markers[kind])


class NativeEvidence:
    """Collect bounded, scoped evidence without retaining native text."""

    def __init__(self):
        self._members: dict[str, dict[str, _Evidence]] = {}
        self._seen: set[tuple[str, str]] = set()
        self._copies: Counter = Counter()
        self._total = 0
        self._uid_count = 0
        self._rule_uid_count = 0
        self._skipped: Counter = Counter()
        self._blocked: set[tuple[str, str]] = set()
        self._count = 0

    def skip(self, reason: str) -> None:
        # Reasons are fixed labels supplied by the archive reader.
        self._skipped[reason] += 1

    def add(self, scope: str, kind: str, size: int, stream: BinaryIO) -> None:
        self._count += 1
        self._total += max(0, size)
        if (not 0 < size <= MAX_NATIVE_FILE_BYTES or self._count > MAX_NATIVE_MEMBERS
                or self._total > MAX_NATIVE_TOTAL_BYTES):
            self.skip("size-or-member-limit")
            return
        key = (scope, kind)
        if key in self._seen or key in self._blocked:
            old = self._members.get(scope, {}).pop(kind, None)
            if old:
                self._uid_count -= len(old.uids or ())
                self._rule_uid_count -= len(old.rule_uids or ())
                self._copies[kind, old.digest] -= 1
            self._blocked.add(key)
            self.skip("duplicate-scope-member")
            return
        self._seen.add(key)
        rule_budget = MAX_NATIVE_RULE_UIDS - self._rule_uid_count if kind in _RULE_KINDS else None
        evidence = _read_evidence(stream, size, MAX_NATIVE_UIDS - self._uid_count, rule_budget)
        if not _recognized(kind, evidence):
            self.skip("unrecognized-structure")
            return
        if evidence.uids is None:
            self.skip("identity-comparison-limit")
        self._uid_count += len(evidence.uids or ())
        self._rule_uid_count += len(evidence.rule_uids or ())
        if kind in _RULE_KINDS and evidence.rule_uids is None:
            self.skip("rule-order-comparison-limit")
        self._members.setdefault(scope, {})[kind] = evidence
        self._copies[(kind, evidence.digest)] += 1

    @staticmethod
    def _rule_placements(responses):
        by_uid = defaultdict(list)
        groups = Counter()

        def walk(entries, scope, parent=None):
            if not isinstance(entries, list):
                return
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                if entry.get("type") in {"access-rule", "nat-rule"}:
                    group = (*scope, parent)
                    groups[group] += 1
                    uid = entry.get("uid")
                    if isinstance(uid, str) and _UUID.fullmatch(uid.encode("utf-8")):
                        by_uid[uid.lower().encode("ascii")].append((group, entry.get("backup-position")))
                elif isinstance(entry.get("rulebase"), list):
                    section = entry.get("backup-placement-uid") or entry.get("uid")
                    if section:
                        walk(entry["rulebase"], scope, section)

        for response in responses or ():
            command = response.get("command")
            domain = response.get("domain_uid")
            data = response.get("data")
            if command not in {"show-access-rulebase", "show-nat-rulebase"} or not domain or not isinstance(data, dict):
                continue
            owner = data.get("uid")
            if owner:
                walk(data.get("rulebase"), (command, domain, owner))
        return by_uid, groups

    @staticmethod
    def _compare_rule_order(uids, placements, groups):
        counts = Counter()
        matched = defaultdict(list)
        native_counts = Counter(uids)
        for uid in uids:
            if native_counts[uid] != 1:
                counts["duplicate_native_uid_occurrences"] += 1
                continue
            candidates = placements.get(uid, ())
            if len(candidates) != 1:
                counts["ambiguous_matches" if candidates else "unmatched"] += 1
                continue
            group, position = candidates[0]
            counts["matched"] += 1
            matched[group].append(position)
        for group, positions in matched.items():
            if len(positions) < 2 or not all(isinstance(p, str) and p for p in positions):
                counts["not_comparable_groups"] += 1
                continue
            if len(set(positions)) != len(positions):
                counts["not_comparable_groups"] += 1
                continue
            counts["comparable_groups"] += 1
            if len(positions) == groups[group]:
                counts["fully_matched_rule_groups"] += 1
            if positions == sorted(positions):
                counts["ascending_lexical_groups"] += 1
            else:
                counts["nonascending_groups"] += 1
        return dict(counts)

    def records(self, inventory=(), responses=()) -> list[dict]:
        result = []
        management_domains = {}
        rule_placements, rule_groups = self._rule_placements(responses)

        def add_management_uid(uid, domain):
            if not isinstance(uid, str) or not isinstance(domain, str):
                return
            if _UUID.fullmatch(uid.encode("utf-8")) and _UUID.fullmatch(domain.encode("utf-8")):
                management_domains.setdefault(uid.lower().encode("ascii"), set()).add(domain.lower())

        for row in inventory or ():
            add_management_uid(row.get("uid"), row.get("domainid"))
        for response in responses or ():
            data = response.get("data")
            if not isinstance(data, dict):
                continue
            objects = data.get("objects")
            if not isinstance(objects, list):
                objects = [data]
            for obj in objects:
                if not isinstance(obj, dict):
                    continue
                domain = obj.get("domain")
                domain_uid = domain.get("uid") if isinstance(domain, dict) else None
                add_management_uid(obj.get("uid"), domain_uid or response.get("domain_uid"))
        for index, members in enumerate(self._members.values(), 1):
            for kind, evidence in members.items():
                # An exact UID-field intersection is evidence only. Native
                # references and definitions can both carry UID fields.
                overlaps = {
                    other_kind: len(evidence.uids & other.uids)
                    for other_kind, other in members.items() if other_kind != kind
                    and evidence.uids is not None and other.uids is not None
                }
                comparable = evidence.uids is not None and bool(management_domains)
                matched = ([len(management_domains[uid]) for uid in evidence.uids
                            if uid in management_domains] if comparable else [])
                result.append({
                    "type": "backup-native-evidence",
                    "name": f"Native backup scope {index} - {kind}",
                    "scope_number": index,
                    "member_kind": kind,
                    "bytes": evidence.size,
                    "byte_identical_copies": self._copies[(kind, evidence.digest)],
                    "field_counts": dict(evidence.fields),
                    "uid_field_count": len(evidence.uids) if evidence.uids is not None else None,
                    "same_scope_uid_field_overlap": overlaps,
                    "management_uid_comparison": (
                        "candidate-only" if comparable else
                        "unknown-native-uid-limit" if evidence.uids is None else
                        "unknown-no-scoped-management-identities"
                    ),
                    "management_uid_single_domain_candidates": matched.count(1) if comparable else None,
                    "management_uid_ambiguous_candidates": sum(n > 1 for n in matched) if comparable else None,
                    "domain_membership_verified": False,
                    "membership_verified": False,
                    "semantics": "unverified-native-structure",
                    **({
                        "native_rule_order_semantics": "candidate-direct-admin-uid-order",
                        "native_rule_order_counts": self._compare_rule_order(
                            evidence.rule_uids, rule_placements, rule_groups
                        ) if evidence.rule_uids is not None and rule_placements else None,
                        "native_rule_uid_occurrences": (
                            len(evidence.rule_uids) if evidence.rule_uids is not None else None
                        ),
                    } if kind in _RULE_KINDS else {}),
                })
        return result

    def diagnostics(self) -> dict:
        return dict(self._skipped)
, re.I,
)
_RULE_KINDS = frozenset({"rulebases", "rulebase", "policy"})


def native_member(name: str) -> tuple[str, str, str] | None:
    """Return internal archive root, directory scope and known member kind."""
    match = _PATH.search(name)
    if not match:
        return None
    prefix, relative = match.groups()
    directory, _, leaf = relative.rpartition("/")
    kind = _KINDS.get(leaf.lower())
    if not kind:
        return None
    base = name[:match.start(1)]
    scope = base + prefix + (directory + "/" if directory else "")
    return base, scope, kind


@dataclass
class _Evidence:
    digest: bytes
    fields: Counter
    uids: set[bytes] | None
    size: int
    native_syntax: bool


def _read_evidence(stream: BinaryIO, size: int, uid_budget: int) -> _Evidence:
    digest = hashlib.sha256()
    fields: Counter = Counter()
    uids: set[bytes] = set()
    uid_complete = True
    pending = b""
    skip_line = False
    remaining = size
    native_syntax = None

    def consume(line):
        nonlocal uid_complete
        if match := _FIELD.match(line):
            fields[match[1].decode("ascii").lower()] += 1
        if uid_complete and (match := _UID.fullmatch(line)):
            uids.add(match[1].lower())
            if len(uids) > uid_budget:
                uids.clear()
                uid_complete = False

    while remaining:
        chunk = stream.read(min(_CHUNK, remaining))
        if not chunk:
            raise CollectionError("Incomplete Check Point native evidence.")
        remaining -= len(chunk)
        digest.update(chunk)
        if native_syntax is None and chunk.strip():
            native_syntax = chunk.lstrip().startswith(b"(")
        lines = (pending + chunk).split(b"\n")
        pending = lines.pop()
        for line in lines:
            if skip_line:
                skip_line = False
            elif len(line) <= _MAX_LINE_BYTES:
                consume(line)
        if len(pending) > _MAX_LINE_BYTES:
            pending = b""
            skip_line = True
    if pending and not skip_line:
        consume(pending)
    return _Evidence(digest.digest(), fields, uids if uid_complete else None, size, bool(native_syntax))


def _recognized(kind: str, evidence: _Evidence) -> bool:
    if not evidence.native_syntax:
        return False
    markers = {
        "objects": ("network_objects", "services"),
        "legacy-objects": ("type",),
        "rulebases": ("rule", "type"),
        "rulebase": ("rules", "type"),
        "policy": ("rulebases", "type"),
        "applications": ("uid",),
    }
    return all(evidence.fields[field] for field in markers[kind])


class NativeEvidence:
    """Collect bounded, scoped evidence without retaining native text."""

    def __init__(self):
        self._members: dict[str, dict[str, _Evidence]] = {}
        self._seen: set[tuple[str, str]] = set()
        self._copies: Counter = Counter()
        self._total = 0
        self._uid_count = 0
        self._skipped: Counter = Counter()
        self._blocked: set[tuple[str, str]] = set()
        self._count = 0

    def skip(self, reason: str) -> None:
        # Reasons are fixed labels supplied by the archive reader.
        self._skipped[reason] += 1

    def add(self, scope: str, kind: str, size: int, stream: BinaryIO) -> None:
        self._count += 1
        self._total += max(0, size)
        if (not 0 < size <= MAX_NATIVE_FILE_BYTES or self._count > MAX_NATIVE_MEMBERS
                or self._total > MAX_NATIVE_TOTAL_BYTES):
            self.skip("size-or-member-limit")
            return
        key = (scope, kind)
        if key in self._seen or key in self._blocked:
            old = self._members.get(scope, {}).pop(kind, None)
            if old:
                self._uid_count -= len(old.uids or ())
                self._copies[kind, old.digest] -= 1
            self._blocked.add(key)
            self.skip("duplicate-scope-member")
            return
        self._seen.add(key)
        evidence = _read_evidence(stream, size, MAX_NATIVE_UIDS - self._uid_count)
        if not _recognized(kind, evidence):
            self.skip("unrecognized-structure")
            return
        if evidence.uids is None:
            self.skip("identity-comparison-limit")
        self._uid_count += len(evidence.uids or ())
        self._members.setdefault(scope, {})[kind] = evidence
        self._copies[(kind, evidence.digest)] += 1

    def records(self, inventory=(), responses=()) -> list[dict]:
        result = []
        management_domains = {}

        def add_management_uid(uid, domain):
            if not isinstance(uid, str) or not isinstance(domain, str):
                return
            if _UUID.fullmatch(uid.encode("utf-8")) and _UUID.fullmatch(domain.encode("utf-8")):
                management_domains.setdefault(uid.lower().encode("ascii"), set()).add(domain.lower())

        for row in inventory or ():
            add_management_uid(row.get("uid"), row.get("domainid"))
        for response in responses or ():
            data = response.get("data")
            if not isinstance(data, dict):
                continue
            objects = data.get("objects")
            if not isinstance(objects, list):
                objects = [data]
            for obj in objects:
                if not isinstance(obj, dict):
                    continue
                domain = obj.get("domain")
                domain_uid = domain.get("uid") if isinstance(domain, dict) else None
                add_management_uid(obj.get("uid"), domain_uid or response.get("domain_uid"))
        for index, members in enumerate(self._members.values(), 1):
            for kind, evidence in members.items():
                # An exact UID-field intersection is evidence only. Native
                # references and definitions can both carry UID fields.
                overlaps = {
                    other_kind: len(evidence.uids & other.uids)
                    for other_kind, other in members.items() if other_kind != kind
                    and evidence.uids is not None and other.uids is not None
                }
                comparable = evidence.uids is not None and bool(management_domains)
                matched = ([len(management_domains[uid]) for uid in evidence.uids
                            if uid in management_domains] if comparable else [])
                result.append({
                    "type": "backup-native-evidence",
                    "name": f"Native backup scope {index} - {kind}",
                    "scope_number": index,
                    "member_kind": kind,
                    "bytes": evidence.size,
                    "byte_identical_copies": self._copies[(kind, evidence.digest)],
                    "field_counts": dict(evidence.fields),
                    "uid_field_count": len(evidence.uids) if evidence.uids is not None else None,
                    "same_scope_uid_field_overlap": overlaps,
                    "management_uid_comparison": (
                        "candidate-only" if comparable else
                        "unknown-native-uid-limit" if evidence.uids is None else
                        "unknown-no-scoped-management-identities"
                    ),
                    "management_uid_single_domain_candidates": matched.count(1) if comparable else None,
                    "management_uid_ambiguous_candidates": sum(n > 1 for n in matched) if comparable else None,
                    "domain_membership_verified": False,
                    "membership_verified": False,
                    "semantics": "unverified-native-structure",
                })
        return result

    def diagnostics(self) -> dict:
        return dict(self._skipped)
