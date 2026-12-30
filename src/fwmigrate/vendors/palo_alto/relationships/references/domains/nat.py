"""NAT policy domain reference collection."""

from __future__ import annotations

from functools import partial

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ....identity import source_identity
from ..index import ReferenceIndex
from ..models import PANReferenceResolution
from ..resolver import resolve_interface_reference, resolve_reference


def collect_nat_references(
    config: PANOSConfig,
    index: ReferenceIndex,
    result: list[PANReferenceResolution],
) -> None:
    for rule in config.nat.rules:
        resolve_rule = partial(resolve_reference, index, rule, owner_family="nat", owner_identity=source_identity(rule))
        for field, names, families in (
            ("from_zones", rule.from_zones, ("zone",)),
            ("to_zones", rule.to_zones, ("zone",)),
            ("source", rule.source, ("address", "address-group")),
            ("destination", rule.destination, ("address", "address-group")),
            ("service", (rule.service,) if rule.service else (), ("service", "service-group")),
            ("tags", rule.tags, ("tag",)),
        ):
            for name in names or ():
                result.append(resolve_rule(field, name, families))
        if rule.to_interface:
            result.append(resolve_interface_reference(index, rule, "to_interface", rule.to_interface, owner_family="nat"))
        if rule.source_translation and getattr(rule.source_translation, "interface", None):
            result.append(
                resolve_interface_reference(
                    index, rule, "source_translation.interface", rule.source_translation.interface, owner_family="nat"
                )
            )
        for branch, field in (
            (rule.source_translation, "source_translation"),
            (rule.destination_translation, "destination_translation"),
            (rule.dynamic_destination_translation, "dynamic_destination_translation"),
        ):
            for attr in ("translated_address", "translated_addresses"):
                names = getattr(branch, attr, None) if branch else None
                for name in (names if isinstance(names, (list, tuple)) else (names,) if names else ()):
                    result.append(resolve_rule(f"{field}.{attr}", name, ("address", "address-group")))


__all__ = ["collect_nat_references"]
