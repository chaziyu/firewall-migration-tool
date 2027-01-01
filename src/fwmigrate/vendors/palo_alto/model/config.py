from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, PrivateAttr

from .certificates.config import PANCertificateConfig
from .common.scope import PANSourceScope
from .common.source_identity import PANExtractionIssue, PANSourceRecord
from .firewall.config import PANFirewallConfig
from .identity.config import PANIdentityConfig
from .logging.config import PANLoggingConfig
from .nat.config import PANNATConfig
from .network.config import PANNetworkConfig
from .objects.config import PANObjectConfig
from .panorama.config import PANPanoramaConfig
from .routing.config import PANRoutingConfig
from .security.config import PANSecurityConfig
from .system.config import PANSystemConfig
from .vpn.config import PANVPNConfig

_DOMAIN_MODELS: dict[str, type[BaseModel]] = {
    "objects": PANObjectConfig,
    "firewall": PANFirewallConfig,
    "network": PANNetworkConfig,
    "routing": PANRoutingConfig,
    "nat": PANNATConfig,
    "vpn": PANVPNConfig,
    "security": PANSecurityConfig,
    "identity": PANIdentityConfig,
    "certificates": PANCertificateConfig,
    "logging": PANLoggingConfig,
    "system": PANSystemConfig,
    "panorama": PANPanoramaConfig,
}

# Maps each flat extractor collection key to (domain_attr, domain_field_name).
COLLECTION_FIELD_OWNERS: dict[str, tuple[str, str]] = {
    field_name: (domain_name, field_name)
    for domain_name, domain_model in _DOMAIN_MODELS.items()
    for field_name in domain_model.model_fields
    if not (domain_name == "panorama" and field_name == "scopes")
}
COLLECTION_FIELD_OWNERS.update(
    {
        "nat_rules": ("nat", "rules"),
        "panorama_scopes": ("panorama", "scopes"),
    }
)


def compose_panos_domains(typed: dict[str, list[Any]]) -> dict[str, BaseModel]:
    """Group extracted flat collection lists into their owning domain configs."""
    buckets: dict[str, dict[str, list[Any]]] = {name: {} for name in _DOMAIN_MODELS}
    for collection_key, items in typed.items():
        owner = COLLECTION_FIELD_OWNERS.get(collection_key)
        if owner is None:
            raise KeyError(f"Unknown PAN-OS collection key: {collection_key!r}")
        domain_name, field_name = owner
        buckets[domain_name][field_name] = items
    return {name: model(**buckets[name]) for name, model in _DOMAIN_MODELS.items()}


def get_panos_collection(config: PANOSConfig, collection_key: str) -> list[Any]:
    """Return the owning domain collection list for a PAN-OS collection key."""
    owner = COLLECTION_FIELD_OWNERS.get(collection_key)
    if owner is None:
        raise KeyError(f"Unknown PAN-OS collection key: {collection_key!r}")
    domain_name, field_name = owner
    return getattr(getattr(config, domain_name), field_name)


class PANOSConfig(BaseModel):
    """Typed, explicit PAN-OS source state organized by owning domain."""

    hostname: str | None = None
    source_version: str | None = None
    detail_version: str | None = None
    source_format: str = "xml"
    scopes: list[PANSourceScope] = Field(default_factory=list)

    objects: PANObjectConfig = Field(default_factory=PANObjectConfig)
    firewall: PANFirewallConfig = Field(default_factory=PANFirewallConfig)
    network: PANNetworkConfig = Field(default_factory=PANNetworkConfig)
    routing: PANRoutingConfig = Field(default_factory=PANRoutingConfig)
    nat: PANNATConfig = Field(default_factory=PANNATConfig)
    vpn: PANVPNConfig = Field(default_factory=PANVPNConfig)
    security: PANSecurityConfig = Field(default_factory=PANSecurityConfig)
    identity: PANIdentityConfig = Field(default_factory=PANIdentityConfig)
    certificates: PANCertificateConfig = Field(default_factory=PANCertificateConfig)
    logging: PANLoggingConfig = Field(default_factory=PANLoggingConfig)
    system: PANSystemConfig = Field(default_factory=PANSystemConfig)
    panorama: PANPanoramaConfig = Field(default_factory=PANPanoramaConfig)

    source_inventory: list[PANSourceRecord] = Field(default_factory=list)
    unknown_paths: list[str] = Field(default_factory=list)
    extraction_issues: list[PANExtractionIssue] = Field(default_factory=list)
    source_accounting: Any | None = None
    _record_associations: dict[int, tuple[Any, ...]] = PrivateAttr(default_factory=dict)
