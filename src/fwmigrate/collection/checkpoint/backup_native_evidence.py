"""Bounded structural evidence from native Check Point backup members.

The native files are not a management API export. Structural counts and
scoped candidate interface attributes are retained; raw paths, text and
content digests never leave this reader.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import io
import re
from typing import BinaryIO

from fwmigrate.collection.contracts import CollectionError

from .backup_kernels import NATIVE
from .backup_native_objects import NativeObjectScanner
from .backup_sqlite_evidence import NativeSQLiteError, read_native_sqlite
from .backup_native_interfaces import (
    MAX_NATIVE_INTERFACE_RECORDS, NativeInterfaceScanner, reconcile_native_interfaces,
)

MAX_NATIVE_FILE_BYTES = 32 * 1024**2
MAX_NATIVE_TOTAL_BYTES = 512 * 1024**2
MAX_NATIVE_MEMBERS = 256
MAX_NATIVE_UIDS = 250_000
MAX_NATIVE_RULE_UIDS = 20_000
MAX_NATIVE_OBJECT_CANDIDATES = 15_000
MAX_NATIVE_OBJECT_REFERENCES = 100_000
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
    rb'\}?"?[ \t]*\)[ \t]*\r?$', re.I,
)
_RULE_KINDS = frozenset({"rulebases", "rulebase", "policy"})


def native_member(name: str) -> tuple[str, str, str] | None:
    """Return internal archive root, directory scope and known member kind."""
    match = _PATH.search(name)
    if not match:
        return None
    prefix, relative = match.groups()
    directory, _, leaf = relative.rpartition("/")
    kind = ("sqlite-updb" if relative.lower() == "local.updb.sqlite" and prefix.endswith("/database/")
            else _KINDS.get(leaf.lower()))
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
    interface_rows: dict | None = None
    interface_skips: dict | None = None
    interface_counts: dict | None = None
    object_candidates: list[dict] | None = None
    object_candidate_counts: dict | None = None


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

    def consume_batch(self, lines: list[bytes]):
        if self.uids is None:
            return
        scan = getattr(NATIVE, "scan_rule_lines", None)
        if scan is None:
            for line in lines:
                self.consume(line)
            return
        state = (
            -1 if self.rule_depth is None else self.rule_depth,
            -1 if self.child_depth is None else self.child_depth,
            -1 if self.admin_depth is None else self.admin_depth,
            self.admin_seen, self.uid, self.ambiguous,
        )
        state, completed = scan(lines, state, self.budget - len(self.uids))
        if completed is None:
            self.uids = None
            self.finish()
            return
        self.uids.extend(completed)
        rule, child, admin, self.admin_seen, self.uid, self.ambiguous = state
        self.rule_depth = None if rule < 0 else rule
        self.child_depth = None if child < 0 else child
        self.admin_depth = None if admin < 0 else admin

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
                   rule_uid_budget: int | None = None,
                   interface_budget: int | None = None,
                   object_budget: int | None = None,
                   object_reference_budget: int = MAX_NATIVE_OBJECT_REFERENCES) -> _Evidence:
    digest = hashlib.sha256()
    fields: Counter = Counter()
    uids: set[bytes] = set()
    uid_complete = True
    pending = b""
    skip_line = False
    remaining = size
    native_syntax = None
    rule_scan = _RuleUIDScanner(rule_uid_budget) if rule_uid_budget is not None else None
    interface_scan = NativeInterfaceScanner(interface_budget) if interface_budget is not None else None
    object_scan = (NativeObjectScanner(object_budget, rules=rule_uid_budget is not None,
                                       reference_budget=object_reference_budget)
                   if object_budget is not None else None)

    def consume(line):
        nonlocal uid_complete
        if rule_scan is not None:
            rule_scan.consume(line)
        if match := _FIELD.match(line):
            field = match[1].lower()
            fields[field.decode("ascii")] += 1
            # A UID line must already match the structural field pattern.
            if field == b"uid" and uid_complete and (identity := _UID.fullmatch(line)):
                uids.add(identity[1].lower())
                if len(uids) > uid_budget:
                    uids.clear()
                    uid_complete = False

    def consume_lines(lines):
        nonlocal uid_complete
        if not NATIVE:
            for line in lines:
                consume(line)
            return
        if rule_scan is not None:
            rule_scan.consume_batch(lines)
        counts, identities = NATIVE.scan_fields(lines, uid_complete)
        fields.update(counts)
        if uid_complete:
            uids.update(identities)
            if len(uids) > uid_budget:
                uids.clear()
                uid_complete = False

    while remaining:
        chunk = stream.read(min(_CHUNK, remaining))
        if not chunk:
            raise CollectionError("Incomplete Check Point native evidence.")
        remaining -= len(chunk)
        digest.update(chunk)
        if interface_scan is not None:
            interface_scan.consume_bytes(chunk)
        if object_scan is not None:
            object_scan.consume(chunk)
        if native_syntax is None and chunk.strip():
            native_syntax = chunk.lstrip().startswith(b"(")
        lines = (pending + chunk).split(b"\n")
        pending = lines.pop()
        if skip_line and lines:
            lines = lines[1:]
            skip_line = False
        consume_lines([line for line in lines if len(line) <= _MAX_LINE_BYTES])
        if len(pending) > _MAX_LINE_BYTES:
            pending = b""
            skip_line = True
    if pending and not skip_line:
        consume_lines([pending])
    if rule_scan is not None:
        rule_scan.finish()
    if interface_scan is not None:
        interface_scan.finish()
    if object_scan is not None:
        object_scan.finish()
    return _Evidence(digest.digest(), fields, uids if uid_complete else None, size, bool(native_syntax),
                     rule_scan.uids if rule_scan is not None else None,
                     interface_scan.rows if interface_scan is not None else None,
                     dict(interface_scan.skips) if interface_scan is not None else None,
                     dict(interface_scan.counts) if interface_scan is not None else None,
                     object_scan.rows if object_scan is not None and not object_scan.invalid else None,
                     dict(object_scan.counts) if object_scan is not None else None)


def _read_sqlite_evidence(stream, size, uid_budget, object_budget, reference_budget):
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(min(_CHUNK, size - len(data)))
        if not chunk:
            raise CollectionError("Incomplete Check Point native evidence.")
        data.extend(chunk)
    digest = hashlib.sha256(data).digest()
    rows, counts = read_native_sqlite(bytes(data), object_budget, reference_budget)
    uids = {row["uid"].encode("ascii") for row in rows if row.get("uid")}
    return _Evidence(digest, Counter({"structured_records": len(rows)}),
                     uids if len(uids) <= uid_budget else None, size, True,
                     object_candidates=rows, object_candidate_counts=counts)


def _recognized(kind: str, evidence: _Evidence) -> bool:
    if not evidence.native_syntax:
        return False
    if kind == "sqlite-updb":
        return True
    if kind == "rulebases" and evidence.fields["rule"] and evidence.fields["disabled"]:
        # Some native rulebase files omit a type field on the outer frame.
        # This recognizes structural evidence only, not policy membership.
        return True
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

    def __init__(self, *, collect_object_candidates=True):
        self.collect_object_candidates = collect_object_candidates
        self._members: dict[str, dict[str, _Evidence]] = {}
        self._seen: set[tuple[str, str]] = set()
        self._copies: Counter = Counter()
        self._total = 0
        self._uid_count = 0
        self._rule_uid_count = 0
        self._interface_count = 0
        self._object_candidate_count = 0
        self._object_reference_count = 0
        self._skipped: Counter = Counter()
        self._blocked: set[tuple[str, str]] = set()
        self._count = 0

    def skip(self, reason: str) -> None:
        # Reasons are fixed labels supplied by the archive reader.
        self._skipped[reason] += 1

    def drop_object_candidates(self) -> None:
        """Release non-SQLite native object candidates once a management dump is found."""
        seen = set()
        for members in self._members.values():
            for kind, evidence in members.items():
                if kind == "sqlite-updb" or evidence.object_candidates is None:
                    continue
                key = (kind, evidence.digest)
                if key not in seen:
                    seen.add(key)
                    self._object_candidate_count = max(0, self._object_candidate_count - len(evidence.object_candidates))
                    self._object_reference_count = max(
                        0,
                        self._object_reference_count - (evidence.object_candidate_counts or {}).get("reference_occurrences", 0),
                    )
                evidence.object_candidates = None
                evidence.object_candidate_counts = None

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
                self._interface_count -= len(old.interface_rows or ())
                self._copies[kind, old.digest] -= 1
                if not self._copies[kind, old.digest] and old.object_candidates is not None:
                    self._object_candidate_count -= len(old.object_candidates)
                    self._object_reference_count -= (old.object_candidate_counts or {}).get("reference_occurrences", 0)
            self._blocked.add(key)
            self.skip("duplicate-scope-member")
            return
        self._seen.add(key)
        rule_budget = MAX_NATIVE_RULE_UIDS - self._rule_uid_count if kind in _RULE_KINDS else None
        uid_budget = MAX_NATIVE_UIDS - self._uid_count
        interface_budget = MAX_NATIVE_INTERFACE_RECORDS - self._interface_count if kind == "objects" else None
        object_budget = (MAX_NATIVE_OBJECT_CANDIDATES - self._object_candidate_count
                         if kind == "sqlite-updb" or (self.collect_object_candidates
                         and (kind == "objects" or kind in _RULE_KINDS))
                         else None)
        reference_budget = MAX_NATIVE_OBJECT_REFERENCES - self._object_reference_count
        # Buffer at most one already-size-bounded member only when a same-size
        # candidate exists. Never retain native text after this call.
        candidates = [previous for members in self._members.values()
                      if (previous := members.get(kind)) is not None and previous.size == size
                      and previous.uids is not None
                      and (rule_budget is None or previous.rule_uids is not None)]
        evidence = None
        def read_member(source):
            if kind == "sqlite-updb":
                return _read_sqlite_evidence(source, size, uid_budget, object_budget, reference_budget)
            return _read_evidence(source, size, uid_budget, rule_budget, interface_budget,
                                  object_budget, reference_budget)

        try:
            evidence = self._read_member_with_copies(stream, size, candidates, uid_budget, rule_budget,
                                                     interface_budget, read_member)
        except NativeSQLiteError as exc:
            self.skip(str(exc))
            return
        if not _recognized(kind, evidence):
            self.skip("unrecognized-structure")
            return
        if evidence.uids is None:
            self.skip("identity-comparison-limit")
        self._uid_count += len(evidence.uids or ())
        self._rule_uid_count += len(evidence.rule_uids or ())
        self._interface_count += len(evidence.interface_rows or ())
        if not self._copies[(kind, evidence.digest)]:
            self._object_candidate_count += len(evidence.object_candidates or ())
            if evidence.object_candidates is not None:
                self._object_reference_count += (evidence.object_candidate_counts or {}).get("reference_occurrences", 0)
        if kind == "objects" and evidence.interface_rows is None:
            self.skip("interface-evidence-incomplete")
        if kind in _RULE_KINDS and evidence.rule_uids is None:
            self.skip("rule-order-comparison-limit")
        self._members.setdefault(scope, {})[kind] = evidence
        self._copies[(kind, evidence.digest)] += 1

    @staticmethod
    def _read_member_with_copies(stream, size, candidates, uid_budget, rule_budget, interface_budget, read_member):
        evidence = None
        if candidates:
            with io.BytesIO() as temporary:
                digest = hashlib.sha256()
                remaining = size
                while remaining:
                    chunk = stream.read(min(_CHUNK, remaining))
                    if not chunk:
                        raise CollectionError("Incomplete Check Point native evidence.")
                    temporary.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
                checksum = digest.digest()
                for previous in candidates:
                    if previous.digest == checksum:
                        # Preserve per-scope logical UID budgets even when the
                        # underlying immutable-by-convention evidence is reused.
                        evidence = _Evidence(
                            checksum, previous.fields,
                            previous.uids if len(previous.uids) <= uid_budget else None,
                            size, previous.native_syntax,
                            previous.rule_uids if rule_budget is not None
                            and len(previous.rule_uids) <= rule_budget else None,
                            previous.interface_rows if interface_budget is not None
                            and previous.interface_rows is not None
                            and len(previous.interface_rows) <= interface_budget else None,
                            previous.interface_skips,
                            previous.interface_counts,
                            previous.object_candidates,
                            previous.object_candidate_counts,
                        )
                        break
                if evidence is None:
                    temporary.seek(0)
                    evidence = read_member(temporary)
        else:
            evidence = read_member(stream)
        return evidence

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

    def records(self, inventory=(), responses=(), *, include_object_candidates=False) -> list[dict]:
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
        if include_object_candidates or any("sqlite-updb" in members for members in self._members.values()):
            seen = set()
            candidate_counts = Counter()
            text_ids = defaultdict(list)
            if include_object_candidates:
                for index, (scope, members) in enumerate(self._members.items(), 1):
                    evidence = members.get("objects")
                    if evidence and evidence.object_candidates is not None:
                        suite = scope.rsplit("/fw1/", 1)[0]
                        for row in evidence.object_candidates:
                            if row.get("uid"):
                                text_ids[(suite, row["uid"])].append((index, row.get("name")))
            for index, (scope, members) in enumerate(self._members.items(), 1):
                for kind, evidence in members.items():
                    if (kind != "sqlite-updb" and (not include_object_candidates or kind not in {"objects"} | _RULE_KINDS)
                            or (kind, evidence.digest) in seen):
                        continue
                    seen.add((kind, evidence.digest))
                    candidate_counts.update(evidence.object_candidate_counts or {})
                    if evidence.object_candidates is None:
                        candidate_counts["incomplete_members"] += 1
                        result.append({
                            "type": "backup-native-evidence-diagnostics",
                            "name": f"Native backup scope {index} - {kind} candidates",
                            "counts": evidence.object_candidate_counts or {},
                            "semantics": "incomplete-native-object-scan",
                        })
                        continue
                    for row in evidence.object_candidates:
                        item = {**row, "native_scope_number": index,
                                "byte_identical_copies": self._copies[(kind, evidence.digest)]}
                        if kind == "sqlite-updb" and text_ids and row.get("uid"):
                            matches = text_ids.get((scope.rsplit("/fw1/", 1)[0], row["uid"]), ())
                            item["native_text_uid_comparison"] = {
                                "candidate_count": len(matches),
                                "same_name_count": sum(name == row.get("name") for _, name in matches),
                                "semantics": "same-suite-uid-only",
                            }
                        result.append(item)
            if candidate_counts:
                result.append({
                    "type": "backup-native-candidate-coverage", "name": "Native candidate coverage",
                    "counts": dict(candidate_counts), "semantics": "structural-candidates-only",
                })
        return result

    def enrich_interfaces(self, responses) -> dict:
        # Identical native copies are not independent evidence.
        unique = {}
        for members in self._members.values():
            evidence = members.get("objects")
            if evidence is not None:
                if evidence.digest not in unique or unique[evidence.digest] is None:
                    unique[evidence.digest] = evidence.interface_rows
        counts = reconcile_native_interfaces(responses, unique.values())
        skips, scanned = Counter(), Counter()
        seen = set()
        for members in self._members.values():
            evidence = members.get("objects")
            if evidence is not None and evidence.digest not in seen:
                seen.add(evidence.digest)
                skips.update(evidence.interface_skips or {})
                scanned.update(evidence.interface_counts or {})
        if skips:
            counts["scanner_skips"] = dict(skips)
        if scanned:
            counts["scanner_counts"] = dict(scanned)
        return counts

    def diagnostics(self) -> dict:
        return dict(self._skipped)
