"""Stable, source-scoped Cisco ASA to Cisco FMC operation and object identities."""

import hashlib
import re


def item_key(scope: str, family: str, source_name: str) -> str:
    digest = hashlib.sha256(f"{scope}\0{family}\0{source_name}".encode("utf-8")).hexdigest()[:16]
    return f"{family}:{digest}"


def sanitize_fmc_name(raw: str, *, max_length: int = 128, fallback: str = "object") -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(raw or "")).strip("._-")
    if not safe:
        safe = fallback
    return safe[:max_length]


class DeterministicNamingRegistry:
    """Allocate deterministic, collision-free FMC target names per object family."""

    def __init__(self) -> None:
        self._used: dict[str, dict[str, str]] = {}

    def allocate(self, family: str, source_key: str, raw_name: str, *, fallback: str = "object") -> str:
        bucket = self._used.setdefault(family, {})
        if source_key in bucket:
            return bucket[source_key]

        base = sanitize_fmc_name(raw_name, fallback=fallback)
        used_lower = {v.casefold() for v in bucket.values()}
        candidate = base
        if candidate.casefold() in used_lower:
            suffix = "_" + hashlib.sha256(f"{family}\0{source_key}".encode("utf-8")).hexdigest()[:6]
            candidate = f"{base[:128 - len(suffix)]}{suffix}"
            counter = 1
            while candidate.casefold() in used_lower:
                tag = f"_{counter}"
                candidate = f"{base[:128 - len(suffix) - len(tag)]}{suffix}{tag}"
                counter += 1
        bucket[source_key] = candidate
        return candidate
