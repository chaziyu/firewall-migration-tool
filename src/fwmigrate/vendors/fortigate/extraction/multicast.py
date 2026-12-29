from __future__ import annotations

from typing import Protocol

from ..model.objects.address import FGMulticastAddress
from ..model.firewall.multicast import FGMulticastPolicy
from .common import evaluate_edit_sequence, iter_grouped_section_edits, source_model_kwargs
from .section_index import SectionIndex


class MulticastConfig(Protocol):
    multicast_addresses: list[FGMulticastAddress]
    multicast_policies: list[FGMulticastPolicy]


def extract_multicast(tree: SectionIndex, config: MulticastConfig) -> None:
    for path, family in (("firewall multicast-address", "ipv4"), ("firewall multicast-address6", "ipv6")):
        for source, edits in iter_grouped_section_edits(tree, path):
            evaluation = evaluate_edit_sequence(path, edits)
            values = source_model_kwargs(
                evaluation, model_type=FGMulticastAddress,
                name=source.edit.name, vdom=source.vdom,
                source_scope=source.source_scope, source_parents=source.parent_objects, source_key=source.edit.name)
            values["family"] = family
            config.multicast_addresses.append(FGMulticastAddress(**values))

    path = "firewall multicast-policy"
    for source, edits in iter_grouped_section_edits(tree, path):
        evaluation = evaluate_edit_sequence(path, edits)
        values = source_model_kwargs(evaluation, model_type=FGMulticastPolicy, vdom=source.vdom, source_key=source.edit.name, source_scope=source.source_scope, source_parents=source.parent_objects)
        try:
            values["policy_id"] = int(source.edit.name)
        except ValueError:
            values["policy_id"] = None
            values["raw_extra"]["unparsed_policy_id"] = source.edit.name
        config.multicast_policies.append(FGMulticastPolicy(**values))
