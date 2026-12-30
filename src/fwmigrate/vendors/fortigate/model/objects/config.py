from __future__ import annotations

from pydantic import BaseModel, Field

from .address import FGAddress, FGAddressGroup, FGMulticastAddress, FGWildcardFQDN
from .address_templates import FGAddress6Template
from .external_resource import FGExternalResource
from .internet_service import FGInternetServiceCustom, FGInternetServiceName
from .proxy_address import FGProxyAddress
from .schedule import FGOneTimeSchedule, FGRecurringSchedule, FGScheduleGroup
from .service import FGService, FGServiceCategory, FGServiceGroup
from .vendor_metadata import FGFirewallRegion, FGVendorMAC


class FGObjectConfig(BaseModel):
    """Own the objects source collections."""

    multicast_addresses: list[FGMulticastAddress] = Field(default_factory=list)
    addresses: list[FGAddress] = Field(default_factory=list)
    address_groups: list[FGAddressGroup] = Field(default_factory=list)
    wildcard_fqdns: list[FGWildcardFQDN] = Field(default_factory=list)
    services: list[FGService] = Field(default_factory=list)
    service_groups: list[FGServiceGroup] = Field(default_factory=list)
    schedule_groups: list[FGScheduleGroup] = Field(default_factory=list)
    one_time_schedules: list[FGOneTimeSchedule] = Field(default_factory=list)
    recurring_schedules: list[FGRecurringSchedule] = Field(default_factory=list)
    internet_service_names: list[FGInternetServiceName] = Field(default_factory=list)
    custom_internet_services: list[FGInternetServiceCustom] = Field(default_factory=list)
    address_templates_ipv6: list[FGAddress6Template] = Field(default_factory=list)
    firewall_regions: list[FGFirewallRegion] = Field(default_factory=list)
    vendor_macs: list[FGVendorMAC] = Field(default_factory=list)
    service_categories: list[FGServiceCategory] = Field(default_factory=list)
    external_resources: list[FGExternalResource] = Field(default_factory=list)
    proxy_addresses: list[FGProxyAddress] = Field(default_factory=list)
