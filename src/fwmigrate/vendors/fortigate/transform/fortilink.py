"""FortiLink source evidence for read-only validation."""
from dataclasses import dataclass

from ..relationships.references import ReferenceKind
from .contracts import EvidenceOrigin
from .effective_values.resolver import classify_source_field


@dataclass(frozen=True, slots=True)
class FortiLinkEvidence:
    entry: object
    matching_interfaces: tuple
    split: str
    version_known: bool
    nonphysical_members: tuple[str, ...]


def transform_fortilink(topology, topology_context, references):
    version_parts = tuple(
        int(part) for part in (topology.fortios_version or "").split(".")[:2] if part.isdigit()
    )
    version_known = version_parts in {(7, 2), (7, 4), (7, 6)}
    result = []
    for entry in topology.interfaces:
        matches = topology_context.interfaces_by_scope_name.get((entry.vdom, entry.name), ())
        split = ""
        nonphysical = []
        if len(matches) == 1:
            interface = matches[0]
            split = (interface.fortilink_split_interface or "").casefold()
            if not split and (interface.fortilink or "").casefold() == "enable":
                evidence = classify_source_field(
                    interface, "fortilink_split_interface", kind="interface", version=topology.fortios_version,
                )
                if (version_parts == (7, 2) and (interface.type or "").casefold() == "aggregate"
                        and evidence.origin not in {EvidenceOrigin.UNSET, EvidenceOrigin.MALFORMED}
                        and getattr(topology, "source_completeness", None) != "partial"):
                    split = "enable"
            for name in interface.members if (interface.fortilink or "").casefold() == "enable" else ():
                member = references.get(ReferenceKind.INTERFACE, vdom=entry.vdom, name=name)
                if (member is None or (member.type or "").casefold() not in {"physical", "ethernet"}
                        or member.interface or member.members):
                    nonphysical.append(name)
        result.append(FortiLinkEvidence(entry, matches, split, version_known, tuple(nonphysical)))
    return tuple(result)
