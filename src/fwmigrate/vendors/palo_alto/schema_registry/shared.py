"""Declarative PAN-OS XML path and primitive source-field metadata."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from types import MappingProxyType
from typing import Mapping


@dataclass(frozen=True, slots=True)
class PANPathSpec:
    name: str
    path_suffix: tuple[str, ...]
    scalar_fields: frozenset[str] = field(default_factory=frozenset)
    member_list_fields: frozenset[str] = field(default_factory=frozenset)
    entry_list_fields: frozenset[str] = field(default_factory=frozenset)
    nested_fields: frozenset[str] = field(default_factory=frozenset)
    field_map: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.name or not self.path_suffix or any(not item for item in self.path_suffix):
            raise ValueError("PAN-OS path specs require a non-empty name and path suffix.")
        categories = (self.scalar_fields, self.member_list_fields, self.entry_list_fields, self.nested_fields)
        for left, right in ((categories[i], categories[j]) for i in range(4) for j in range(i + 1, 4)):
            overlap = left & right
            if overlap:
                raise ValueError(f"{self.name!r}: fields {sorted(overlap)!r} have incompatible categories")
        known = set().union(*categories)
        if set(self.field_map) - known:
            raise ValueError(f"{self.name!r}: field mappings must refer to registered fields")
        if any(not source or not target for source, target in self.field_map.items()):
            raise ValueError(f"{self.name!r}: field mappings cannot contain empty names")
        if len(set(self.field_map.values())) != len(self.field_map):
            raise ValueError(f"{self.name!r}: field mappings must have unique model targets")
        object.__setattr__(self, "field_map", MappingProxyType(dict(self.field_map)))


_REGISTRY: dict[str, PANPathSpec] = {}
_SUFFIX_INDEX: dict[tuple[str, ...], PANPathSpec] = {}
_SUFFIX_LENGTHS: tuple[int, ...] = ()

# Structural containers that may legitimately appear before a registered
# vendor-object suffix. Unknown containers fail closed so a future PAN-OS
# subtree cannot be reinterpreted as a known object merely because it ends in
# a familiar tag sequence such as address/entry.
_STRUCTURAL_CONTEXT_SEGMENTS = frozenset({
    "config",
    "devices",
    "device",
    "entry",
    "shared",
    "vsys",
    "device-group",
    "template",
    "template-stack",
    "network",
    "deviceconfig",
    "user-id",
    "rulebase",
    "pre-rulebase",
    "post-rulebase",
    "crypto-profiles",
    "profiles",
    "server-profile",
    "log-settings",
    "threats",
    "mgt-config",
    "user-id-collector",
})


@lru_cache(maxsize=1)
def _known_context_segments() -> frozenset[str]:
    suffix_segments = {
        segment
        for spec in _REGISTRY.values()
        for segment in spec.path_suffix
    }
    nested_segments = {
        segment
        for spec in _REGISTRY.values()
        for nested_path in spec.nested_fields
        for segment in nested_path.split("/")
        if segment and segment != "*"
    }
    return _STRUCTURAL_CONTEXT_SEGMENTS | frozenset(suffix_segments | nested_segments)


def _context_is_supported(path: tuple[str, ...], spec: PANPathSpec) -> bool:
    prefix_length = len(path) - len(spec.path_suffix)
    if prefix_length <= 0:
        return False
    prefix = path[:prefix_length]
    if prefix[0] != "config":
        return False
    known = _known_context_segments()
    return all(segment in known for segment in prefix)


def _longest_suffix_match(path: tuple[str, ...]) -> PANPathSpec | None:
    path_len = len(path)
    for length in _SUFFIX_LENGTHS:
        if path_len >= length:
            spec = _SUFFIX_INDEX.get(path[-length:])
            if spec is not None:
                return spec
    return None


def register_path(spec: PANPathSpec) -> None:
    global _SUFFIX_LENGTHS
    if spec.name in _REGISTRY:
        raise ValueError(f"PAN-OS path already registered: {spec.name!r}")
    if spec.path_suffix in _SUFFIX_INDEX:
        raise ValueError(f"PAN-OS path suffix already registered: {spec.path_suffix!r}")
    _REGISTRY[spec.name] = spec
    _SUFFIX_INDEX[spec.path_suffix] = spec
    _SUFFIX_LENGTHS = tuple(sorted({len(s) for s in _SUFFIX_INDEX}, reverse=True))
    _known_context_segments.cache_clear()
    match_path_spec.cache_clear()


def get_path_spec(name: str) -> PANPathSpec | None:
    return _REGISTRY.get(name)


@lru_cache(maxsize=4096)
def match_path_spec(path: tuple[str, ...]) -> PANPathSpec | None:
    match = _longest_suffix_match(path)
    if match is None or not _context_is_supported(path, match):
        return None
    ancestors = [
        spec
        for end in range(1, len(path))
        for length in _SUFFIX_LENGTHS
        if end >= length and (spec := _SUFFIX_INDEX.get(path[end - length:end])) is not None
    ]
    if ancestors and not (
        match.name == "interface_unit"
        and any(spec.name.startswith("interface_") for spec in ancestors)
    ):
        return None
    return match


def registered_paths() -> tuple[str, ...]:
    return tuple(sorted(_REGISTRY))


def _spec(name: str, suffix: tuple[str, ...], *, scalar=(), members=(), entries=(), nested=(), field_map=None) -> None:
    register_path(PANPathSpec(name, suffix, frozenset(scalar), frozenset(members), frozenset(entries), frozenset(nested), field_map or {}))

