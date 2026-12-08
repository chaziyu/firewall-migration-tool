"""Deterministic Naming Registry for PAN-OS 11.1 target namespaces."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any

from ..models import MigrationDecision, stable_id
from ..target.capabilities import get_capability


def _sha_suffix(seed: str, length: int = 6) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:length]


@dataclass(frozen=True, slots=True)
class NamingAllocation:
    source_context: str | None
    source_kind: str
    raw_name: str
    target_vsys: str
    target_namespace: str
    object_type: str
    target_name: str
    was_sanitized: bool
    had_collision: bool
    target_conflict: bool = False


class DeterministicNamingRegistry:
    def __init__(self, target_vsys: str, *, rename_on_conflict: bool = False) -> None:
        self.target_vsys = target_vsys
        self.rename_on_conflict = rename_on_conflict
        self.source_to_target: dict[tuple[str | None, str, str], NamingAllocation] = {}
        self.target_to_source: dict[tuple[str, str, str], tuple[str | None, str, str]] = {}
        self._inline_dedup: dict[tuple[str, str], str] = {}
        self._existing_target: dict[tuple[str, str], dict[str, Any]] = {}
        self.decisions: list[MigrationDecision] = []

    def register_existing_target_object(self, namespace: str, name: str, fingerprint: Any) -> None:
        self._existing_target.setdefault((self.target_vsys, namespace), {})[name] = fingerprint

    def _sanitize(self, raw: str, object_type: str) -> tuple[str, bool]:
        cap = get_capability(object_type)
        cleaned = re.sub(r"[^A-Za-z0-9_.:/@ -]", "_", raw.strip())
        if object_type in {"schedule", "zone", "virtual_router", "static_route", "ike_crypto", "ipsec_crypto", "ike_gateway", "ipsec_tunnel"}:
            cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", cleaned)
        if not cleaned:
            cleaned = "obj"
        changed = cleaned != raw
        if cleaned in cap.reserved_names:
            cleaned = f"asa_{cleaned}"
            changed = True
        if len(cleaned) > cap.max_name_length:
            suf = _sha_suffix(raw, 6)
            keep = max(1, cap.max_name_length - 7)
            cleaned = f"{cleaned[:keep]}_{suf}"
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
        skey = (source_context, source_kind, raw_name)
        if skey in self.source_to_target:
            return self.source_to_target[skey]

        cap = get_capability(object_type)
        ns = cap.namespace
        candidate, sanitized = self._sanitize(exact_target_name or raw_name, object_type)
        existing_ns = self._existing_target.get((self.target_vsys, ns), {})
        had_collision = False
        target_conflict = False

        def _taken(name: str) -> bool:
            return (self.target_vsys, ns, name) in self.target_to_source or name in cap.reserved_names

        if candidate in existing_ns and semantic_fingerprint is not None and existing_ns[candidate] != semantic_fingerprint:
            if self.rename_on_conflict:
                had_collision = True
                keep = max(1, cap.max_name_length - 7)
                counter = 0
                while True:
                    suf = _sha_suffix(f"{source_context}:{source_kind}:{raw_name}:{counter}", 6)
                    attempt = f"{candidate[:keep]}_{suf}"
                    if not _taken(attempt) and attempt not in existing_ns:
                        candidate = attempt
                        break
                    counter += 1
                self.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "pan-rename", source_context, raw_name, candidate),
                        code="TARGET_NAME_CONFLICT",
                        severity="warning",
                        source_context=source_context,
                        source_reference=raw_name,
                        affected_items=(candidate,),
                        reason=f"Target PAN-OS {object_type} '{raw_name}' existed with different semantics; renamed to '{candidate}'.",
                        required_action="Confirm renamed object references.",
                        resolved=True,
                    )
                )
            else:
                target_conflict = True
                self.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "pan-conflict-name", source_context, raw_name, candidate),
                        code="TARGET_NAME_CONFLICT",
                        severity="blocker",
                        source_context=source_context,
                        source_reference=raw_name,
                        affected_items=(candidate,),
                        reason=f"Target PAN-OS {object_type} '{candidate}' already exists with different semantics.",
                        required_action="Resolve target conflict or enable rename_on_conflict.",
                    )
                )

        if not target_conflict and _taken(candidate):
            had_collision = True
            keep = max(1, cap.max_name_length - 7)
            counter = 0
            while True:
                suf = _sha_suffix(f"{source_context}:{source_kind}:{raw_name}:{counter}", 6)
                attempt = f"{candidate[:keep]}_{suf}"
                if not _taken(attempt) and (attempt not in existing_ns or existing_ns[attempt] == semantic_fingerprint):
                    candidate = attempt
                    break
                counter += 1

        alloc = NamingAllocation(
            source_context=source_context,
            source_kind=source_kind,
            raw_name=raw_name,
            target_vsys=self.target_vsys,
            target_namespace=ns,
            object_type=object_type,
            target_name=candidate,
            was_sanitized=sanitized,
            had_collision=had_collision,
            target_conflict=target_conflict,
        )
        self.source_to_target[skey] = alloc
        if (self.target_vsys, ns, candidate) not in self.target_to_source:
            self.target_to_source[(self.target_vsys, ns, candidate)] = skey
        return alloc

    def allocate_inline(
        self,
        *,
        source_context: str | None,
        prefix: str,
        canonical_value: str,
        object_type: str,
        semantic_fingerprint: Any,
    ) -> NamingAllocation:
        cap = get_capability(object_type)
        dkey = (object_type, f"{source_context or ''}:{canonical_value}")
        if dkey in self._inline_dedup:
            return self.source_to_target[(source_context, f"inline_{object_type}", self._inline_dedup[dkey])]
        safe_val = re.sub(r"[^A-Za-z0-9_.-]", "_", canonical_value)
        raw_name = f"{prefix}_{safe_val}"
        if len(raw_name) > cap.max_name_length:
            suf = _sha_suffix(canonical_value, 8)
            keep = max(1, cap.max_name_length - 9 - len(prefix))
            raw_name = f"{prefix}_{safe_val[:keep]}_{suf}"
        self._inline_dedup[dkey] = raw_name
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
