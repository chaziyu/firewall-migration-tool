from __future__ import annotations

from pydantic import BaseModel, Field

from .application_override import PANApplicationOverrideRule
from .authentication import PANAuthenticationRule
from .decryption import PANDecryptionRule, PANTunnelInspectRule
from .dos import PANDoSRule
from .qos import PANQoSRule
from .security_rule import PANDefaultSecurityRule, PANSecurityRule


class PANFirewallConfig(BaseModel):
    """Aggregate of extracted PAN-OS firewall policy domain source models."""

    security_rules: list[PANSecurityRule] = Field(default_factory=list)
    default_security_rules: list[PANDefaultSecurityRule] = Field(default_factory=list)
    qos_rules: list[PANQoSRule] = Field(default_factory=list)
    decryption_rules: list[PANDecryptionRule] = Field(default_factory=list)
    tunnel_inspect_rules: list[PANTunnelInspectRule] = Field(default_factory=list)
    app_override_rules: list[PANApplicationOverrideRule] = Field(default_factory=list)
    authentication_rules: list[PANAuthenticationRule] = Field(default_factory=list)
    dos_rules: list[PANDoSRule] = Field(default_factory=list)
