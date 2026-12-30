"""Ancestor-aware PAN-OS XML traversal context."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, replace
import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope


_INTERFACE_FAMILIES = frozenset({"ethernet", "aggregate-ethernet", "loopback", "tunnel", "vlan"})
_RULEBASE_POSITIONS = {
    "pre-rulebase": "pre",
    "rulebase": "local",
    "post-rulebase": "post",
}


@dataclass(frozen=True)
class PANWalkContext:
    """Immutable traversal context derived strictly from XML ancestors."""

    device_name: str | None = None
    device_serial: str | None = None
    vsys: str | None = None
    device_group: str | None = None
    parent_device_group: str | None = None
    template: str | None = None
    template_stack: str | None = None
    scope: PANSourceScope | None = None
    rulebase_position: str | None = None
    interface_name: str | None = None
    interface_family: str | None = None
    source_ancestry: tuple[tuple[str, str | None, int], ...] = ()


def _serial(element: ET.Element) -> str | None:
    for attribute in ("serial", "serial-number", "serialnumber"):
        if element.get(attribute):
            return element.get(attribute)
    return None


def transition_context(
    element: ET.Element,
    path: tuple[str, ...],
    parent: PANWalkContext,
    child_index: int = 0,
) -> PANWalkContext:
    """Advance walk context for a single XML element start transition."""
    context = parent
    if element.tag == "shared":
        context = replace(context, scope=PANSourceScope(kind="shared", name="shared"))

    parent_tag = path[-1] if path else None
    if element.tag in _INTERFACE_FAMILIES:
        context = replace(context, interface_family=element.tag, interface_name=None)
    if element.tag == "entry" and parent_tag in _INTERFACE_FAMILIES:
        context = replace(context, interface_name=element.get("name"), interface_family=parent_tag)

    if element.tag == "entry" and parent_tag in {"devices", "device"}:
        if "device-group" in path:
            context = replace(context, device_serial=_serial(element) or element.get("name"))
        elif context.scope and context.scope.kind in {"template", "template-stack"}:
            name, serial = element.get("name"), _serial(element)
            scope = context.scope.model_copy(
                update={
                    "device_name": name,
                    "device_serial": serial,
                    "template_provenance": {
                        **context.scope.template_provenance,
                        "managed_device": name,
                        "managed_device_serial": serial,
                    },
                }
            )
            context = replace(context, device_name=name, device_serial=serial, scope=scope)
        else:
            name = element.get("name")
            serial = _serial(element)
            context = replace(
                context,
                device_name=name,
                device_serial=serial,
                scope=PANSourceScope(
                    kind="device",
                    name=name or "device",
                    device_name=name,
                    device_serial=serial,
                ),
            )

    if element.tag == "entry" and parent_tag in {"template", "template-stack"}:
        name = element.get("name") or parent_tag
        context = replace(
            context,
            template=name if parent_tag == "template" else context.template,
            template_stack=name if parent_tag == "template-stack" else context.template_stack,
            scope=PANSourceScope(
                kind=parent_tag,
                name=name,
                device_name=context.device_name,
                device_serial=context.device_serial,
                template_stack=name if parent_tag == "template-stack" else None,
                template_provenance=(
                    {"template": name} if parent_tag == "template" else {"template_stack": name}
                ),
            ),
        )

    if element.tag == "entry" and parent_tag == "device-group":
        name = element.get("name") or "device-group"
        parent_device_group = element.findtext("parent-dg")
        context = replace(
            context,
            device_group=name,
            parent_device_group=parent_device_group,
            scope=PANSourceScope(
                kind="device-group",
                name=name,
                device_name=context.device_name,
                device_serial=context.device_serial,
                device_group=name,
                parent_device_group=parent_device_group,
            ),
        )

    if element.tag == "entry" and parent_tag == "vsys":
        name = element.get("name") or "vsys"
        if context.scope and context.scope.kind in {"template", "template-stack"}:
            scope = context.scope.model_copy(
                update={
                    "vsys": name,
                    "template_provenance": {**context.scope.template_provenance, "vsys": name},
                }
            )
        else:
            scope = PANSourceScope(
                kind="vsys",
                name=name,
                device_name=context.device_name,
                device_serial=context.device_serial,
                vsys=name,
                device_group=context.device_group,
                parent_device_group=context.parent_device_group,
            )
        context = replace(context, vsys=name, scope=scope)

    rulebase_position = _RULEBASE_POSITIONS.get(element.tag)
    if rulebase_position is not None:
        context = replace(context, rulebase_position=rulebase_position)
    if element.tag == "entry":
        context = replace(
            context,
            source_ancestry=parent.source_ancestry
            + (("/".join(path + (element.tag,)), element.get("name"), child_index),),
        )
    return context


# Alias used by internal callers matching previous naming.
_transition = transition_context


def walk_pan_source(root: ET.Element) -> Iterator[tuple[ET.Element, tuple[str, ...], PANWalkContext]]:
    """Yield each XML element with context derived only from its ancestors."""

    def visit(element: ET.Element, path: tuple[str, ...], context: PANWalkContext, child_index: int = 0):
        current_path = path + (element.tag,)
        current_context = transition_context(element, path, context, child_index)
        yield element, current_path, current_context
        for index, child in enumerate(element):
            yield from visit(child, current_path, current_context, index)

    yield from visit(root, (), PANWalkContext())
