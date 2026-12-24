"""Deterministic Naming Registry for FortiOS 7.4.6 target namespaces."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any

from ..models import MigrationDecision, stable_id
from ..target.capabilities import get_capability


def _stable_hash_suffix(seed: str, length: int = 6) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:length]


@dataclass(frozen=True, slots=True)
class NamingAllocation:
    source_context: str | None
    source_kind: str
    raw_name: str
    target_vdom: str
    target_namespace: str
    object_type: str
    target_name: str
    was_sanitized: bool
    had_collision: bool
    target_conflict: bool = False
    canonical_key: str | None = None


class DeterministicNamingRegistry:
    """Bijective deterministic source-to-target naming within each target namespace."""

    def __init__(self, target_vdom: str, *, rename_on_conflict: bool = False) -> None:
        self.target_vdom = target_vdom
        self.rename_on_conflict = rename_on_conflict
        self.source_to_target: dict[tuple[str | None, str, str], NamingAllocation] = {}
        self.target_to_source: dict[tuple[str, str, str], tuple[str | None, str, str]] = {}
        self._inline_dedup: dict[tuple[str, str], str] = {}
        self._existing_target_names: dict[tuple[str, str], dict[str, Any]] = {}
        self.decisions: list[MigrationDecision] = []

    def register_existing_target_object(
        self,
        target_namespace: str,
        target_name: str,
        semantic_fingerprint: Any,
    ) -> None:
        self._existing_target_names.setdefault((self.target_vdom, target_namespace), {})[target_name] = semantic_fingerprint

    def _sanitize(self, raw_name: str, object_type: str) -> tuple[str, bool]:
        cap = get_capability(object_type)
        # Replace spaces and disallowed characters with underscore deterministically
        cleaned = re.sub(r"[^A-Za-z0-9_.:/@+-]", "_", raw_name.strip())
        if object_type in {"interface", "zone", "schedule_onetime", "schedule_recurring", "schedule_group", "phase1_interface", "phase2_interface"}:
            cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", cleaned)
        if not cleaned:
            cleaned = "obj"
        changed = cleaned != raw_name
        if cleaned in cap.reserved_names:
            cleaned = f"asa_{cleaned}"
            changed = True
        if len(cleaned) > cap.max_name_length:
            suffix = _stable_hash_suffix(raw_name, 6)
            keep = max(1, cap.max_name_length - 7)
            cleaned = f"{cleaned[:keep]}_{suffix}"
            changed = True
        return cleaned, changed

    def allocate(
        self,
        *,
        source_context: str | None,
        source_kind: str,
        raw_name: str,
        object_type: str,
        semantic_fingerprint: Any = None,
        exact_target_name: str | None = None,
    ) -> NamingAllocation:
        src_key = (source_context, source_kind, raw_name)
        if src_key in self.source_to_target:
            return self.source_to_target[src_key]

        cap = get_capability(object_type)
        ns = cap.namespace
        candidate, sanitized = self._sanitize(exact_target_name or raw_name, object_type)
        had_collision = False
        target_conflict = False

        existing_ns = self._existing_target_names.get((self.target_vdom, ns), {})
        ns_key = (self.target_vdom, ns)

        def _is_taken(name: str) -> bool:
            if (self.target_vdom, ns, name) in self.target_to_source:
                return True
            if name in cap.reserved_names:
                return True
            return False

        # Check conflict against target snapshot first
        if candidate in existing_ns:
            existing_fp = existing_ns[candidate]
            if semantic_fingerprint is not None and existing_fp != semantic_fingerprint:
                if self.rename_on_conflict:
                    had_collision = True
                    target_conflict = False
                    suffix = _stable_hash_suffix(f"{source_context}:{source_kind}:{raw_name}", 6)
                    keep = max(1, cap.max_name_length - 7)
                    renamed = f"{candidate[:keep]}_{suffix}"
                    counter = 1
                    while _is_taken(renamed) or renamed in existing_ns:
                        suffix = _stable_hash_suffix(f"{source_context}:{source_kind}:{raw_name}:{counter}", 6)
                        renamed = f"{candidate[:keep]}_{suffix}"
                        counter += 1
                    self.decisions.append(
                        MigrationDecision(
                            decision_id=stable_id("dec", "rename", source_context, raw_name, renamed),
                            code="TARGET_NAME_CONFLICT",
                            severity="warning",
                            source_context=source_context,
                            source_reference=raw_name,
                            affected_items=(renamed,),
                            reason=f"Target {object_type} '{candidate}' exists with different semantics; renamed to '{renamed}' per rename_on_conflict=True.",
                            required_action="Confirm renamed object references before deployment.",
                            resolved=True,
                        )
                    )
                    candidate = renamed
                else:
                    target_conflict = True
                    self.decisions.append(
                        MigrationDecision(
                            decision_id=stable_id("dec", "conflict", source_context, raw_name, candidate),
                            code="TARGET_NAME_CONFLICT",
                            severity="blocker",
                            source_context=source_context,
                            source_reference=raw_name,
                            affected_items=(candidate,),
                            reason=f"Target {object_type} '{candidate}' already exists with different semantics; silent overwrite is forbidden.",
                            required_action="Resolve conflict on target or enable explicit rename_on_conflict.",
                            resolved=False,
                        )
                    )

        # Resolve intra-migration collisions deterministically
        if not target_conflict and _is_taken(candidate):
            had_collision = True
            counter = 0
            while True:
                seed = f"{source_context}:{source_kind}:{raw_name}:{counter}"
                suffix = _stable_hash_suffix(seed, 6)
                keep = max(1, cap.max_name_length - 7)
                attempt = f"{candidate[:keep]}_{suffix}"
                if not _is_taken(attempt) and (attempt not in existing_ns or existing_ns[attempt] == semantic_fingerprint):
                    candidate = attempt
                    break
                counter += 1

        allocation = NamingAllocation(
            source_context=source_context,
            source_kind=source_kind,
            raw_name=raw_name,
            target_vdom=self.target_vdom,
            target_namespace=ns,
            object_type=object_type,
            target_name=candidate,
            was_sanitized=sanitized,
            had_collision=had_collision,
            target_conflict=target_conflict,
            canonical_key=f"{ns_key[0]}:{ns_key[1]}:{candidate}",
        )
        self.source_to_target[src_key] = allocation
        if (self.target_vdom, ns, candidate) not in self.target_to_source:
            self.target_to_source[(self.target_vdom, ns, candidate)] = src_key
        return allocation

    def allocate_inline(
        self,
        *,
        source_context: str | None,
        prefix: str,
        canonical_value: str,
        object_type: str,
        semantic_fingerprint: Any,
    ) -> NamingAllocation:
        """Deterministically name and deduplicate inline literals across rules."""
        cap = get_capability(object_type)
        dedup_key = (object_type, f"{source_context or ''}:{canonical_value}")
        if dedup_key in self._inline_dedup:
            existing_raw = self._inline_dedup[dedup_key]
            return self.source_to_target[(source_context, f"inline_{object_type}", existing_raw)]

        safe_val = re.sub(r"[^A-Za-z0-9_.-]", "_", canonical_value)
        raw_name = f"{prefix}_{safe_val}"
        if len(raw_name) > cap.max_name_length:
            suffix = _stable_hash_suffix(canonical_value, 8)
            keep = max(1, cap.max_name_length - 9 - len(prefix))
            raw_name = f"{prefix}_{safe_val[:keep]}_{suffix}"
        self._inline_dedup[dedup_key] = raw_name
        return self.allocate(
            source_context=source_context,
            source_kind=f"inline_{object_type}",
            raw_name=raw_name,
            object_type=object_type,
            semantic_fingerprint=semantic_fingerprint,
        )

    def mapping_pairs(self) -> tuple[tuple[str, str], ...]:
        return tuple(
            sorted(
                (f"{ctx or 'default'}:{kind}:{raw}", alloc.target_name)
                for (ctx, kind, raw), alloc in self.source_to_target.items()
            )
        )
