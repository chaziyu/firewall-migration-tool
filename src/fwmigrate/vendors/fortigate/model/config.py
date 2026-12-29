from __future__ import annotations

from collections.abc import Mapping

from pydantic import BaseModel, Field, model_validator

from ._compat import FlatConfigAccessors, adapt_flat_collections
from .system.config import FGSystemConfig
from .network.config import FGNetworkConfig
from .routing.config import FGRoutingConfig
from .firewall.config import FGFirewallConfig
from .objects.config import FGObjectConfig
from .nat.config import FGNATConfig
from .vpn.config import FGVPNConfig
from .security.config import FGSecurityConfig
from .identity.config import FGIdentityConfig
from .switching.config import FGSwitchingConfig
from .wireless.config import FGWirelessConfig
from .logging.config import FGLoggingConfig
from .certificates.config import FGCertificateConfig
from .automation.config import FGAutomationConfig


class FortiGateConfig(FlatConfigAccessors, BaseModel):
    """Aggregate of extracted FortiGate source objects by owning domain."""

    @model_validator(mode="before")
    @classmethod
    def adapt_legacy_input(cls, value):
        if isinstance(value, Mapping):
            retired = {"vips_ipv6", "vip_groups_ipv6", "ip_pools_ipv6", "dhcp_servers_ipv6"} & value.keys()
            if retired:
                raise ValueError(f"Use canonical family collections instead of {', '.join(sorted(retired))}")
        return adapt_flat_collections(value)

    system: FGSystemConfig = Field(default_factory=FGSystemConfig)
    network: FGNetworkConfig = Field(default_factory=FGNetworkConfig)
    routing: FGRoutingConfig = Field(default_factory=FGRoutingConfig)
    firewall: FGFirewallConfig = Field(default_factory=FGFirewallConfig)
    objects: FGObjectConfig = Field(default_factory=FGObjectConfig)
    nat: FGNATConfig = Field(default_factory=FGNATConfig)
    vpn: FGVPNConfig = Field(default_factory=FGVPNConfig)
    security: FGSecurityConfig = Field(default_factory=FGSecurityConfig)
    identity: FGIdentityConfig = Field(default_factory=FGIdentityConfig)
    switching: FGSwitchingConfig = Field(default_factory=FGSwitchingConfig)
    wireless: FGWirelessConfig = Field(default_factory=FGWirelessConfig)
    logging: FGLoggingConfig = Field(default_factory=FGLoggingConfig)
    certificates: FGCertificateConfig = Field(default_factory=FGCertificateConfig)
    automation: FGAutomationConfig = Field(default_factory=FGAutomationConfig)
