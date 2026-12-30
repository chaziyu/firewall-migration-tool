from __future__ import annotations

from pydantic import BaseModel, Field

from .logical_router import PANLogicalRouter
from .policy_based_forwarding import PANPolicyBasedForwardingRule
from .virtual_router import PANVirtualRouter


class PANRoutingConfig(BaseModel):
    """Aggregate of extracted PAN-OS routing domain source models."""

    virtual_routers: list[PANVirtualRouter] = Field(default_factory=list)
    logical_routers: list[PANLogicalRouter] = Field(default_factory=list)
    pbf_rules: list[PANPolicyBasedForwardingRule] = Field(default_factory=list)
