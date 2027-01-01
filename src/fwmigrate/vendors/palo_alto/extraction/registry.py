"""Unified PAN-OS section schema and extractor registry."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from types import MappingProxyType
from typing import Any, Literal
import xml.etree.ElementTree as ET

from .context import PANWalkContext

PANSectionExtractor = Callable[
    [ET.Element, tuple[str, ...], PANWalkContext, int, "PANSectionSpec"],
    Any,
]
PANSectionClassification = Literal["typed", "inventory_only", "unsupported"]

_FIELD_ALIASES = {
    "password_configured": ("phash", "password"),
    "group_object_attributes": ("group-object-attributes",),
    "group_member_attributes": ("group-member-attributes",),
    "group_name_attributes": ("group-name-attributes",),
    "user_object_attributes": ("user-object-attributes",),
    "user_name_attributes": ("user-name-attributes",),
    "user_email_attributes": ("user-email-attributes",),
    "group_email_attributes": ("group-email-attributes",),
    "container_object_attributes": ("container-object-attributes",),
    "ldap_serial_number_check": ("ldap-serial-number-check",),
    "alternate_username_1": ("alternate-username-1",),
    "alternate_username_2": ("alternate-username-2",),
    "alternate_username_3": ("alternate-username-3",),
    "last_modify_attribute": ("last-modify-attribute",),
    "pre_shared_key_configured": ("pre-shared-key",),
}


@dataclass(frozen=True, slots=True)
class PANFieldReaderSpec:
    """Prepared XML leaf names for one typed model field."""

    target: str
    xml_tags: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PANSectionSpec:
    """Single authoritative definition for a PAN-OS XML section."""

    section_id: str
    xml_paths: tuple[tuple[str, ...], ...]
    collection_path: str | None = None
    model_type: type[Any] | None = None
    scalar_fields: frozenset[str] = field(default_factory=frozenset)
    member_list_fields: frozenset[str] = field(default_factory=frozenset)
    entry_list_fields: frozenset[str] = field(default_factory=frozenset)
    nested_fields: frozenset[str] = field(default_factory=frozenset)
    field_map: Mapping[str, str] = field(default_factory=dict)
    extractor: PANSectionExtractor | None = None
    classification: PANSectionClassification = "typed"
    collection_key: str | None = None
    mapped_fields: Mapping[str, str] = field(init=False, repr=False, compare=False)
    field_readers: tuple[PANFieldReaderSpec, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.section_id:
            raise ValueError("PAN-OS section specs require a non-empty section_id.")
        if not self.xml_paths or any(not path or any(not seg for seg in path) for path in self.xml_paths):
            raise ValueError(f"{self.section_id!r}: xml_paths must contain non-empty segment tuples.")
        if len(set(self.xml_paths)) != len(self.xml_paths):
            raise ValueError(f"{self.section_id!r}: xml_paths must not contain duplicate paths.")
        categories = (
            self.scalar_fields,
            self.member_list_fields,
            self.entry_list_fields,
            self.nested_fields,
        )
        for left, right in ((categories[i], categories[j]) for i in range(4) for j in range(i + 1, 4)):
            overlap = left & right
            if overlap:
                raise ValueError(f"{self.section_id!r}: fields {sorted(overlap)!r} have incompatible categories")
        known = set().union(*categories)
        if set(self.field_map) - known:
            raise ValueError(f"{self.section_id!r}: field mappings must refer to registered fields")
        if any(not source or not target for source, target in self.field_map.items()):
            raise ValueError(f"{self.section_id!r}: field mappings cannot contain empty names")
        if len(set(self.field_map.values())) != len(self.field_map):
            raise ValueError(f"{self.section_id!r}: field mappings must have unique model targets")
        if self.classification == "typed":
            if not self.collection_path:
                raise ValueError(f"{self.section_id!r}: typed sections require a collection_path.")
            if self.extractor is None and self.model_type is None:
                raise ValueError(f"{self.section_id!r}: typed sections require either extractor or model_type.")
        object.__setattr__(self, "field_map", MappingProxyType(dict(self.field_map)))
        object.__setattr__(
            self,
            "mapped_fields",
            MappingProxyType({target: source for source, target in self.field_map.items()}),
        )
        readers = []
        if self.model_type is not None:
            mapped = {target: source for source, target in self.field_map.items()}
            for field_name in self.model_type.model_fields:
                if field_name in {"raw_extra", "explicit_fields", "name", "source_path", "scope", "source_order"}:
                    continue
                tags = tuple(dict.fromkeys(tag for tag in (
                    mapped.get(field_name),
                    *_FIELD_ALIASES.get(field_name, ()),
                    field_name.replace("_", "-"),
                ) if tag))
                readers.append(PANFieldReaderSpec(field_name, tags))
        object.__setattr__(self, "field_readers", tuple(readers))

    @property
    def name(self) -> str:
        return self.section_id

    @property
    def path_suffix(self) -> tuple[str, ...]:
        return self.xml_paths[0]

    @property
    def resolved_collection_key(self) -> str | None:
        if self.collection_key is not None:
            return self.collection_key
        if self.collection_path is None:
            return None
        return self.collection_path.rsplit(".", 1)[-1]


_REGISTRY: dict[str, PANSectionSpec] = {}
_SUFFIX_INDEX: dict[tuple[str, ...], PANSectionSpec] = {}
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
        for path in spec.xml_paths
        for segment in path
    }
    nested_segments = {
        segment
        for spec in _REGISTRY.values()
        for nested_path in spec.nested_fields
        for segment in nested_path.split("/")
        if segment and segment != "*"
    }
    return _STRUCTURAL_CONTEXT_SEGMENTS | frozenset(suffix_segments | nested_segments)


def _context_is_supported(path: tuple[str, ...], suffix: tuple[str, ...]) -> bool:
    prefix_length = len(path) - len(suffix)
    if prefix_length <= 0:
        return False
    prefix = path[:prefix_length]
    if prefix[0] != "config":
        return False
    known = _known_context_segments()
    return all(segment in known for segment in prefix)


def _longest_suffix_match(path: tuple[str, ...]) -> tuple[PANSectionSpec, tuple[str, ...]] | None:
    path_len = len(path)
    for length in _SUFFIX_LENGTHS:
        if path_len >= length:
            suffix = path[-length:]
            spec = _SUFFIX_INDEX.get(suffix)
            if spec is not None:
                return spec, suffix
    return None


def _invalidate_caches() -> None:
    _known_context_segments.cache_clear()
    match_section_spec.cache_clear()


def register_section(spec: PANSectionSpec) -> None:
    """Register a PAN-OS section spec, rejecting duplicate IDs or XML paths."""
    global _SUFFIX_LENGTHS
    if spec.section_id in _REGISTRY:
        raise ValueError(f"PAN-OS section already registered: {spec.section_id!r}")
    for xml_path in spec.xml_paths:
        if xml_path in _SUFFIX_INDEX:
            raise ValueError(
                f"PAN-OS XML path already registered: {xml_path!r} "
                f"(conflicts with {_SUFFIX_INDEX[xml_path].section_id!r})"
            )
    _REGISTRY[spec.section_id] = spec
    for xml_path in spec.xml_paths:
        _SUFFIX_INDEX[xml_path] = spec
    _SUFFIX_LENGTHS = tuple(sorted({len(s) for s in _SUFFIX_INDEX}, reverse=True))
    _invalidate_caches()


def section_spec(
    section_id: str,
    xml_paths: tuple[tuple[str, ...], ...],
    collection_path: str | None = None,
    *,
    model_type: type[Any] | None = None,
    scalar: tuple[str, ...] = (),
    members: tuple[str, ...] = (),
    entries: tuple[str, ...] = (),
    nested: tuple[str, ...] = (),
    field_map: Mapping[str, str] | None = None,
    extractor: PANSectionExtractor | None = None,
    classification: PANSectionClassification = "typed",
    collection_key: str | None = None,
) -> PANSectionSpec:
    """Convenience constructor for declarative domain ``sections.py`` modules."""
    return PANSectionSpec(
        section_id=section_id,
        xml_paths=xml_paths,
        collection_path=collection_path,
        model_type=model_type,
        scalar_fields=frozenset(scalar),
        member_list_fields=frozenset(members),
        entry_list_fields=frozenset(entries),
        nested_fields=frozenset(nested),
        field_map=field_map or {},
        extractor=extractor,
        classification=classification,
        collection_key=collection_key,
    )


def get_section_spec(section_id: str) -> PANSectionSpec | None:
    return _REGISTRY.get(section_id)


@lru_cache(maxsize=4096)
def match_section_spec(path: tuple[str, ...]) -> PANSectionSpec | None:
    found = _longest_suffix_match(path)
    if found is None:
        return None
    match, suffix = found
    if not _context_is_supported(path, suffix):
        return None
    ancestors = [
        spec
        for end in range(1, len(path))
        for length in _SUFFIX_LENGTHS
        if end >= length and (spec := _SUFFIX_INDEX.get(path[end - length:end])) is not None
    ]
    if ancestors and not (
        match.section_id == "interface_unit"
        and any(spec.section_id.startswith("interface_") for spec in ancestors)
    ):
        return None
    return match


def registered_section_ids() -> tuple[str, ...]:
    return tuple(sorted(_REGISTRY))


def registered_section_specs() -> tuple[PANSectionSpec, ...]:
    return tuple(_REGISTRY[key] for key in sorted(_REGISTRY))


def registered_typed_collections() -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                spec.resolved_collection_key
                for spec in _REGISTRY.values()
                if spec.classification == "typed" and spec.resolved_collection_key is not None
            }
        )
    )


def registered_typed_domains() -> frozenset[str]:
    return frozenset(
        spec.section_id
        for spec in _REGISTRY.values()
        if spec.classification == "typed"
    )


def collection_mappings() -> dict[str, str]:
    """Return mapping of section_id -> owning collection_path for typed sections."""
    return {
        spec.section_id: spec.collection_path
        for spec in _REGISTRY.values()
        if spec.classification == "typed" and spec.collection_path is not None
    }


def _bootstrap_domain_sections() -> None:
    from .certificates.sections import SECTIONS as CERTIFICATE_SECTIONS
    from .firewall.sections import SECTIONS as FIREWALL_SECTIONS
    from .identity.sections import SECTIONS as IDENTITY_SECTIONS
    from .logging.sections import SECTIONS as LOGGING_SECTIONS
    from .nat.sections import SECTIONS as NAT_SECTIONS
    from .network.sections import SECTIONS as NETWORK_SECTIONS
    from .objects.sections import SECTIONS as OBJECT_SECTIONS
    from .panorama.sections import SECTIONS as PANORAMA_SECTIONS
    from .routing.sections import SECTIONS as ROUTING_SECTIONS
    from .security.sections import SECTIONS as SECURITY_SECTIONS
    from .system.sections import SECTIONS as SYSTEM_SECTIONS
    from .vpn.sections import SECTIONS as VPN_SECTIONS

    for group in (
        OBJECT_SECTIONS,
        FIREWALL_SECTIONS,
        NETWORK_SECTIONS,
        ROUTING_SECTIONS,
        NAT_SECTIONS,
        VPN_SECTIONS,
        SECURITY_SECTIONS,
        IDENTITY_SECTIONS,
        CERTIFICATE_SECTIONS,
        LOGGING_SECTIONS,
        SYSTEM_SECTIONS,
        PANORAMA_SECTIONS,
    ):
        for spec in group:
            register_section(spec)


# Clear-named aliases matching the unified registry API.
get_path_spec = get_section_spec
match_path_spec = match_section_spec
register_path = register_section
registered_paths = registered_section_ids
