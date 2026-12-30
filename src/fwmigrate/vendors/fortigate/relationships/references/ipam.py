"""Parent-scoped IPAM pool indexes and resolution."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class IPAMPoolIndex:
    """Name candidates for one IPAM settings object."""

    parent: Any
    pools_by_name: dict[str, tuple[Any, ...]]

    def resolve(self, name: str | None) -> str | None:
        if not name:
            return None
        matches = self.pools_by_name.get(name, ())
        if len(matches) == 1:
            return "MATCHED"
        if len(matches) > 1:
            return "AMBIGUOUS"
        return "Missing from source (backup may be incomplete)"


def build_ipam_pool_index(ipam: Any) -> IPAMPoolIndex:
    pools_by_name: dict[str, list[Any]] = defaultdict(list)
    for pool in ipam.pools:
        pools_by_name[pool.name].append(pool)
    return IPAMPoolIndex(
        parent=ipam,
        pools_by_name={name: tuple(pools) for name, pools in pools_by_name.items()},
    )


def resolve_ipam_pool(ipam: Any, name: str | None, *, index: IPAMPoolIndex | None = None) -> str | None:
    """Resolve a pool name within its owning IPAM settings object."""
    if not name:
        return None
    pool_index = index if index is not None else build_ipam_pool_index(ipam)
    if pool_index.parent is not ipam:
        raise ValueError("IPAM pool index belongs to a different settings object")
    return pool_index.resolve(name)


__all__ = ["IPAMPoolIndex", "build_ipam_pool_index", "resolve_ipam_pool"]
