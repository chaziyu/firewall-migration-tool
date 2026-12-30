"""Vendor-native adapter for offline FMC REST bundles."""

from __future__ import annotations

import json

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes

from ...ingestion.detector import FMC_BUNDLE_FORMAT, is_fmc_bundle_payload
from ...model import CiscoFTDConfig
from .context import FMCParsingContext, items_of
from .extractors import (
    extract_access_control,
    extract_addresses,
    extract_inspection,
    extract_interfaces,
    extract_management,
    extract_nat,
    extract_routing,
    extract_services,
    extract_vpn,
)


def is_fmc_bundle(content: str) -> bool:
    try:
        payload = json.loads(content)
    except (TypeError, ValueError):
        return False
    return is_fmc_bundle_payload(payload)


class CiscoFMCBundleParser:
    """Decode authoritative FMC API data into Cisco FTD source state."""

    def __init__(self, content: str, *, payload: dict | None = None):
        if payload is None:
            payload = json.loads(content)
        if not isinstance(payload, dict):
            raise ValueError("FMC bundle must be a JSON object")
        if payload.get("format") not in {None, FMC_BUNDLE_FORMAT}:
            raise ValueError(f"Unsupported FMC bundle format: {payload.get('format')!r}")
        self.payload = payload
        domain = payload.get("domain") if isinstance(payload.get("domain"), dict) else {}
        self.domain_id = domain.get("id") or payload.get("domainUUID")
        self.domain_name = domain.get("name")
        self.context = f"fmc:{self.domain_name}" if self.domain_name else None

    def _object_collections(self) -> dict[str, list[dict]]:
        objects = self.payload.get("objects") if isinstance(self.payload.get("objects"), dict) else {}
        names = (
            "networkaddresses", "hosts", "networks", "ranges", "fqdnobjects", "networkgroups", "protocolportobjects",
            "portobjectgroups", "securityzones", "interfacegroups",
            "applications", "timeranges", "users", "ips", "filepolicies", "decryptionpolicies", "dnspolicies",
            "intrusionpolicies", "realms", "realmusergroups", "realmusers", "localrealmusers", "s2svpns", "ravpns",
            "variablesets", "urlcategories", "vlanobjects", "ipv4addresspools", "ipv6addresspools", "grouppolicies",
            "certificatemaps", "dhcpipv6pools", "certenrollments", "internalcertificates", "ikev1policies",
            "ikev2policies", "ikev1ipsecproposals", "ikev2ipsecproposals", "customsiurllists", "customsiiplists",
            "siurllists", "siurlfeeds", "prefilterpolicies", "identitypolicies", "networkanalysispolicies",
            "slamonitors", "device_certificates",
        )
        collections = {name: items_of(objects.get(name)) for name in names}
        collections.update(
            {name: items for name, value in objects.items() if name not in collections and (items := items_of(value))}
        )
        return collections

    def parse_source(self) -> CiscoFTDConfig:
        objects = self._object_collections()
        ctx = FMCParsingContext.from_payload(self.payload, objects)
        extracted = {}
        for extractor in (
            extract_addresses,
            extract_services,
            extract_access_control,
            extract_nat,
            extract_interfaces,
            extract_routing,
            extract_inspection,
            extract_vpn,
            extract_management,
        ):
            extracted.update(extractor(ctx))

        config = CiscoFTDConfig(
            input_source_type=ctx.plane,
            source_plane=ctx.plane,
            source_metadata={
                "domain_id": ctx.domain_id,
                "domain_name": ctx.domain_name,
                "fmc_version": ctx.fmc_version,
                **({"configuration_state": ctx.collection["configuration_state"]} if ctx.collection.get("configuration_state") else {}),
                "scope": sanitize_source_attributes(ctx.scope) if ctx.scope else None,
                "devices": [
                    sanitize_source_attributes(
                        {
                            "id": dev.get("id"),
                            "name": dev.get("name"),
                            "type": dev.get("type"),
                            "model": dev.get("model"),
                            "domain_id": ctx.domain_id,
                        }
                    )
                    for dev in items_of(ctx.payload.get("devices"))
                ],
                "ha_pairs": sanitize_source_attributes(objects.get("ha_pairs", [])),
                "clusters": sanitize_source_attributes(objects.get("clusters", [])),
                "device_groups": sanitize_source_attributes(objects.get("device_groups", [])),
                "source": ctx.payload.get("source", "fmc-rest-api"),
                "collection": ctx.collection,
                "coverage": ctx.payload.get("coverage", {}),
            },
            collection_metadata=ctx.collection_metadata,
            unsupported_evidence=[
                {
                    "source_path": part.name,
                    "reason": "FMC collection incomplete",
                    "status": part.status,
                    "complete": part.complete,
                    "count": part.count,
                }
                for part in ctx.collection_metadata.parts
                if not part.complete
            ]
            + [
                {
                    "source_path": f"fmc/coverage/{area}",
                    "reason": detail.get("reason", "Source area status"),
                    "status": detail.get("status"),
                    "source": detail.get("source"),
                }
                for area, detail in (ctx.payload.get("coverage") or {}).items()
                if isinstance(detail, dict) and detail.get("status") in {"UNAVAILABLE", "SOURCE_ONLY"}
            ],
            device_interfaces=[],
            **extracted,
        )
        if isinstance(config.source_metadata.get("coverage"), dict):
            config.set_source_coverage(config.source_metadata["coverage"])
        return config


__all__ = ["CiscoFMCBundleParser", "FMC_BUNDLE_FORMAT", "is_fmc_bundle"]
