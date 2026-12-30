from __future__ import annotations

from pydantic import BaseModel, Field

from .administration import FGAdminProfile, FGAdministrator
from .diagnostics import FGAffinityInterrupt, FGOnDemandSniffer, FGSerialPort
from .dns import FGDNSDatabase, FGDNSSettings
from .email import FGEmailAlertSettings, FGEmailServer
from .fortiguard import FGFortiGuard
from .ha import FGHASettings
from .ntp import FGNTPSettings
from .settings import FGGlobalSettings, FGSessionTTLPort, FGSystemSettings
from .snmp import FGSNMPCommunity, FGSNMPSysinfo, FGSNMPUser
from .storage import FGSystemStorage


class FGSystemConfig(BaseModel):
    """Own the system source collections."""

    session_ttl_ports: list[FGSessionTTLPort] = Field(default_factory=list)
    on_demand_sniffers: list[FGOnDemandSniffer] = Field(default_factory=list)
    affinity_interrupts: list[FGAffinityInterrupt] = Field(default_factory=list)
    serial_ports: list[FGSerialPort] = Field(default_factory=list)
    dns_databases: list[FGDNSDatabase] = Field(default_factory=list)
    administrators: list[FGAdministrator] = Field(default_factory=list)
    admin_profiles: list[FGAdminProfile] = Field(default_factory=list)
    global_settings: tuple[FGGlobalSettings, ...] = ()
    system_settings: list[FGSystemSettings] = Field(default_factory=list)
    dns_settings: tuple[FGDNSSettings, ...] = ()
    email_alert_settings: list[FGEmailAlertSettings] = Field(default_factory=list)
    email_servers: list[FGEmailServer] = Field(default_factory=list)
    ntp_settings: tuple[FGNTPSettings, ...] = ()
    ha_settings: list[FGHASettings] = Field(default_factory=list)
    snmp_sysinfo: list[FGSNMPSysinfo] = Field(default_factory=list)
    snmp_communities: list[FGSNMPCommunity] = Field(default_factory=list)
    snmp_users: list[FGSNMPUser] = Field(default_factory=list)
    fortiguard: list[FGFortiGuard] = Field(default_factory=list)
    system_storage_entries: list[FGSystemStorage] = Field(default_factory=list)
