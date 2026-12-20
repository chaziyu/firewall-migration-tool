"""Deterministic PAN-OS 11.1 naming registry for Check Point migrations."""

import hashlib
import re


def item_key(scope: str, family: str, source_name: str) -> str:
    digest = hashlib.sha256(f"{scope}\0{family}\0{source_name}".encode("utf-8")).hexdigest()[:16]
    return f"{family}:{digest}"


def sanitize_pan_name(raw: str, *, max_length: int = 63, fallback: str = "object") -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(raw or "")).strip("._-")
    if not safe:
        safe = fallback
    return safe[:max_length]


class DeterministicNamingRegistry:
    """Allocate deterministic, collision-free PAN-OS names per object family."""

    def __init__(self) -> None:
        self._used: dict[str, dict[str, str]] = {}

    def allocate(
        self,
        family: str,
        source_key: str,
        raw_name: str,
        *,
        max_length: int = 63,
        fallback: str = "object",
    ) -> str:
        namespace = {'address_group': 'address', 'vip': 'address', 'exclusion_member': 'address', 'service_group': 'service'}.get(family, family)
        bucket = self._used.setdefault(namespace, {})
        source_key = f'{family}:{source_key}'
        if source_key in bucket:
            return bucket[source_key]
        base = sanitize_pan_name(raw_name, max_length=max_length, fallback=fallback)
        if base.casefold() in {"any", "all", "application-default", "intrazone-default", "interzone-default"}:
            base = ("cp_" + base)[:max_length]
        used_lower = {v.casefold() for v in bucket.values()}
        candidate = base
        if candidate.casefold() in used_lower:
            suffix = "_" + hashlib.sha256(f"{family}\0{source_key}".encode("utf-8")).hexdigest()[:6]
            candidate = f"{base[:max_length - len(suffix)]}{suffix}"
            counter = 1
            while candidate.casefold() in used_lower:
                tag = f"_{counter}"
                candidate = f"{base[:max_length - len(suffix) - len(tag)]}{suffix}{tag}"
                counter += 1
        bucket[source_key] = candidate
        return candidate
