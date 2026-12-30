"""PAN-OS objects domain section specifications."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress, PANAddressGroup, PANRegion
from fwmigrate.vendors.palo_alto.model.objects.application import PANApplicationGroup, PANCustomApplication
from fwmigrate.vendors.palo_alto.model.objects.external_list import (
    PANCustomThreat,
    PANCustomURLCategory,
    PANDataPattern,
    PANDeviceObject,
    PANExternalList,
)
from fwmigrate.vendors.palo_alto.model.objects.schedule import PANSchedule
from fwmigrate.vendors.palo_alto.model.objects.service import PANService, PANServiceGroup
from fwmigrate.vendors.palo_alto.model.objects.tag import PANTag

from ..common import common_source_kwargs, extract_named, extract_structured, source_fields, value
from ..context import PANWalkContext
from ..registry import PANSectionSpec, section_spec
from .address import extract_address
from .application import extract_custom_application, extract_external_list
from .schedule import extract_schedule
from .service import extract_service


def extract_tag(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
    spec: PANSectionSpec,
) -> PANTag:
    extra, explicit = source_fields(element, spec)
    return PANTag(
        **common_source_kwargs(element, path, context, source_order),
        color=value(element, "color"),
        comments=value(element, "comments"),
        raw_extra=extra,
        explicit_fields=explicit,
    )


SECTIONS = (
    section_spec(
        "address",
        (("address", "entry"),),
        "objects.addresses",
        model_type=PANAddress,
        scalar=("ip-netmask", "ip-range", "ip-wildcard", "fqdn", "description"),
        members=("tag",),
        field_map={"ip-netmask": "ip_netmask", "ip-range": "ip_range", "ip-wildcard": "ip_wildcard", "tag": "tags"},
        extractor=extract_address,
    ),
    section_spec(
        "tag",
        (("tag", "entry"),),
        "objects.tags",
        model_type=PANTag,
        scalar=("color", "comments"),
        extractor=extract_tag,
    ),
    section_spec(
        "address_group",
        (("address-group", "entry"),),
        "objects.address_groups",
        model_type=PANAddressGroup,
        scalar=("description",),
        nested=("static", "dynamic"),
        members=("tag",),
        field_map={"static": "static_members", "dynamic": "dynamic_filter", "tag": "tags"},
        extractor=extract_address,
    ),
    section_spec(
        "service",
        (("service", "entry"),),
        "objects.services",
        model_type=PANService,
        scalar=("description",),
        members=("tag",),
        nested=(
            "protocol",
            "protocol/tcp",
            "protocol/udp",
            "protocol/sctp",
            "protocol/*/port",
            "protocol/*/source-port",
            "protocol/*/override",
        ),
        field_map={"tag": "tags"},
        extractor=extract_service,
    ),
    section_spec(
        "service_group",
        (("service-group", "entry"),),
        "objects.service_groups",
        model_type=PANServiceGroup,
        scalar=("description", "disable-override"),
        members=("members", "tag"),
        field_map={"tag": "tags", "disable-override": "disable_override"},
        extractor=extract_service,
    ),
    section_spec(
        "schedule",
        (("schedule", "entry"),),
        "objects.schedules",
        model_type=PANSchedule,
        nested=(
            "schedule-type",
            "schedule-type/recurring",
            "schedule-type/recurring/daily",
            "schedule-type/recurring/weekly",
            "schedule-type/non-recurring",
        ),
        field_map={"schedule-type": "recurring"},
        extractor=extract_schedule,
    ),
    section_spec(
        "application_group",
        (("application-group", "entry"),),
        "objects.application_groups",
        model_type=PANApplicationGroup,
        members=("members",),
        scalar=("disable-override",),
        field_map={"disable-override": "disable_override"},
        extractor=extract_named(PANApplicationGroup),
    ),
    section_spec(
        "custom_application",
        (("application", "entry"),),
        "objects.custom_applications",
        model_type=PANCustomApplication,
        scalar=("category", "subcategory", "technology", "risk", "description", "tunnel-other-application"),
        nested=("signature",),
        field_map={"tunnel-other-application": "tunnel_other_application"},
        extractor=extract_custom_application,
    ),
    section_spec(
        "region",
        (("region", "entry"),),
        "objects.regions",
        model_type=PANRegion,
        members=("address",),
        nested=("geo-location",),
        field_map={"address": "addresses", "geo-location": "geo_location"},
        extractor=extract_structured(PANRegion, dict_fields={"geo-location": "geo_location"}),
    ),
    section_spec(
        "external_list",
        (("external-list", "entry"),),
        "objects.external_lists",
        model_type=PANExternalList,
        scalar=("description", "url", "certificate-profile", "username"),
        nested=("type", "recurring"),
        field_map={"certificate-profile": "certificate_profile"},
        extractor=extract_external_list,
    ),
    section_spec(
        "custom_url_category",
        (("custom-url-category", "entry"),),
        "objects.custom_url_categories",
        model_type=PANCustomURLCategory,
        members=("list",),
        scalar=("type", "description"),
        field_map={"list": "list_entries"},
        extractor=extract_named(PANCustomURLCategory),
    ),
    section_spec(
        "data_pattern",
        (("data-patterns", "entry"),),
        "objects.data_patterns",
        model_type=PANDataPattern,
        scalar=("description",),
        nested=("pattern-type",),
        field_map={"pattern-type": "pattern_type"},
        extractor=extract_structured(PANDataPattern, dict_fields={"pattern-type": "pattern_type"}),
    ),
    section_spec(
        "custom_threat_vulnerability",
        (("threats", "vulnerability", "entry"),),
        "objects.custom_threats",
        model_type=PANCustomThreat,
        scalar=("threatname", "severity", "category", "comment"),
        nested=("default-action",),
        field_map={"default-action": "default_action"},
        extractor=extract_structured(
            PANCustomThreat,
            dict_fields={"default-action": "default_action"},
            static_attrs={"threat_type": "vulnerability"},
        ),
    ),
    section_spec(
        "custom_threat_spyware",
        (("threats", "spyware", "entry"),),
        "objects.custom_threats",
        model_type=PANCustomThreat,
        scalar=("threatname", "severity", "category", "comment"),
        nested=("default-action",),
        field_map={"default-action": "default_action"},
        extractor=extract_structured(
            PANCustomThreat,
            dict_fields={"default-action": "default_action"},
            static_attrs={"threat_type": "spyware"},
        ),
    ),
    section_spec(
        "device_object_shared",
        (("shared", "devices", "entry"),),
        "objects.device_objects",
        model_type=PANDeviceObject,
        scalar=("description", "source"),
        members=("tag",),
        field_map={"tag": "tags"},
        extractor=extract_named(PANDeviceObject),
    ),
    section_spec(
        "device_object_vsys",
        (("vsys", "entry", "devices", "entry"),),
        "objects.device_objects",
        model_type=PANDeviceObject,
        scalar=("description", "source"),
        members=("tag",),
        field_map={"tag": "tags"},
        extractor=extract_named(PANDeviceObject),
    ),
)
