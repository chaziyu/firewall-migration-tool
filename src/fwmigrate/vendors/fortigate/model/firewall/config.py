from __future__ import annotations

from pydantic import BaseModel, Field

from .dos import FGDoSPolicy
from .local_in import FGLocalInPolicy
from .multicast import FGMulticastPolicy
from .policy import FGFirewallPolicy, FGSecurityPolicy
from .proxy import FGProxyPolicy
from .session_helper import FGSessionHelper


class FGFirewallConfig(BaseModel):
    """Own the firewall source collections."""

    multicast_policies: list[FGMulticastPolicy] = Field(default_factory=list)
    firewall_policies: list[FGFirewallPolicy] = Field(default_factory=list)
    security_policies: list[FGSecurityPolicy] = Field(default_factory=list)
    dos_policies: list[FGDoSPolicy] = Field(default_factory=list)
    session_helpers: list[FGSessionHelper] = Field(default_factory=list)
    proxy_policies: list[FGProxyPolicy] = Field(default_factory=list)
    local_in_policies: list[FGLocalInPolicy] = Field(default_factory=list)
