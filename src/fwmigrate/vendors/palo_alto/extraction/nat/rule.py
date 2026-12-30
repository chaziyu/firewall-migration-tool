"""PAN-OS NAT rule extraction."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes
from fwmigrate.vendors.palo_alto.model.nat.rule import PANNATRule
from fwmigrate.vendors.palo_alto.model.nat.translation import (
    PANDNSRewrite,
    PANDestinationTranslation,
    PANDynamicDestinationTranslation,
    PANDynamicIPAndPortTranslation,
    PANDynamicIPTranslation,
    PANStaticIPTranslation,
)

from ..common import (
    common_source_kwargs,
    raw_extra,
    source_fields,
    structured_xml_capture,
    typed_fields,
    value,
    values,
)
from ..context import PANWalkContext
from ..registry import PANSectionSpec


def _source(element: ET.Element):
    node = element.find("source-translation")
    if node is None:
        return None
    for branch in ("dynamic-ip-and-port", "persistent-dynamic-ip-and-port", "dynamic-ip"):
        dynamic = node.find(branch)
        if dynamic is None:
            continue
        interface = dynamic.find("interface-address")
        known = (
            {"translated-address", "interface-address", "fallback"}
            if branch == "dynamic-ip"
            else {"translated-address", "interface-address"}
        )
        extra, explicit = typed_fields(
            dynamic,
            known,
            {"translated-address": "translated_addresses", "fallback": "fallback"},
        )
        explicit.discard("interface-address")
        explicit.add("translation_type")
        if interface is not None:
            explicit.update(
                field
                for field, child in (("interface", "interface"), ("ip", "ip"))
                if interface.find(child) is not None
            )
        interface_extra = raw_extra(interface, {"interface", "ip"}) if interface is not None else {}
        if interface_extra:
            extra["interface-address"] = interface_extra
        fields = dict(
            translation_type=branch,
            translated_addresses=values(dynamic, "translated-address"),
            interface=value(interface, "interface"),
            ip=value(interface, "ip"),
            raw_extra=extra,
            explicit_fields=explicit,
        )
        if branch == "dynamic-ip":
            fallback = dynamic.find("fallback")
            fields["fallback"] = (
                sanitize_source_attributes(structured_xml_capture(fallback))
                if fallback is not None
                else None
            )
            return PANDynamicIPTranslation(**fields)
        return PANDynamicIPAndPortTranslation(**fields)
    static = node.find("static-ip")
    if static is not None:
        extra, explicit = typed_fields(
            static,
            {"translated-address", "bi-directional"},
            {"translated-address": "translated_address", "bi-directional": "bi_directional"},
        )
        explicit.add("translation_type")
        return PANStaticIPTranslation(
            translation_type="static-ip",
            translated_address=value(static, "translated-address"),
            bi_directional=value(static, "bi-directional"),
            raw_extra=extra,
            explicit_fields=explicit,
        )
    return None


def _destination(element: ET.Element):
    node = element.find("destination-translation")
    if node is None:
        return None
    extra, explicit = typed_fields(
        node,
        {"translated-address", "translated-port", "dns-rewrite"},
        {"translated-address": "translated_address", "translated-port": "translated_port"},
    )
    rewrite = node.find("dns-rewrite")
    dns = None
    if rewrite is not None:
        rewrite_extra, rewrite_explicit = typed_fields(rewrite, {"direction"})
        dns = PANDNSRewrite(
            direction=value(rewrite, "direction"),
            raw_extra=rewrite_extra,
            explicit_fields=rewrite_explicit,
        )
        explicit.add("dns_rewrite")
    return PANDestinationTranslation(
        translated_address=value(node, "translated-address"),
        translated_port=value(node, "translated-port"),
        dns_rewrite=dns,
        raw_extra=extra,
        explicit_fields=explicit,
    )


def _dynamic_destination(element: ET.Element):
    node = element.find("dynamic-destination-translation")
    if node is None:
        return None
    rewrite = node.find("dns-rewrite")
    dns = None
    if rewrite is not None:
        branch = next(iter(rewrite), None)
        if branch is None:
            dns = PANDNSRewrite(enabled=None, explicit_fields=set())
        else:
            extra, explicit = typed_fields(branch, {"direction"})
            dns = PANDNSRewrite(
                enabled=branch.tag,
                direction=value(branch, "direction"),
                raw_extra=extra,
                explicit_fields={"enabled", *explicit},
            )
    distribution_node = node.find("distribution")
    distribution = next(iter(distribution_node), None) if distribution_node is not None else None
    distribution_text = value(node, "distribution")
    extra, explicit = typed_fields(
        node,
        {"translated-address", "translated-port", "distribution", "dns-rewrite"},
        {
            "translated-address": "translated_addresses",
            "translated-port": "translated_port",
            "distribution": "distribution",
        },
    )
    explicit.discard("dns-rewrite")
    if distribution is not None:
        extra["distribution"] = sanitize_source_attributes(structured_xml_capture(distribution_node))
    supported = {"round-robin", "source-ip-hash", "ip-modulo", "ip-hash", "least-sessions"}
    if distribution_node is not None and distribution is None and distribution_text not in supported:
        extra["distribution"] = structured_xml_capture(distribution_node)
    return PANDynamicDestinationTranslation(
        translated_addresses=values(node, "translated-address"),
        translated_port=value(node, "translated-port"),
        distribution=distribution.tag if distribution is not None and not distribution_text else distribution_text,
        dns_rewrite=dns,
        raw_extra=extra,
        explicit_fields=explicit,
    )


def extract_nat(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANNATRule:
    extra, explicit = source_fields(element, spec)
    source_translation = _source(element)
    source_node = element.find("source-translation")
    if source_node is not None:
        wrapper_extra = raw_extra(
            source_node,
            {"dynamic-ip-and-port", "persistent-dynamic-ip-and-port", "dynamic-ip", "static-ip"},
        )
        if wrapper_extra:
            extra["source-translation"] = wrapper_extra
    return PANNATRule(
        **common_source_kwargs(element, path, context, source_order, include_rulebase=True),
        from_zones=values(element, "from"),
        to_zones=values(element, "to"),
        source=values(element, "source"),
        destination=values(element, "destination"),
        service=value(element, "service"),
        disabled=value(element, "disabled"),
        active_active_device_binding=value(element, "active-active-device-binding"),
        nat_type=value(element, "nat-type"),
        to_interface=value(element, "to-interface"),
        tags=values(element, "tag"),
        group_tag=value(element, "group-tag"),
        description=value(element, "description"),
        source_translation=source_translation,
        destination_translation=_destination(element),
        dynamic_destination_translation=_dynamic_destination(element),
        raw_extra=extra,
        explicit_fields=explicit,
    )
