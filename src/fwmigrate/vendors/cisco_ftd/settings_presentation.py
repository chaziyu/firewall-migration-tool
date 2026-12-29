"""Presentation names and structured fields for explicit archived settings."""

# Values describe labels and display kinds only. They do not establish applicability.
_SCALARS = {
    "model": ("Device model", "text"), "sw_version": ("Firmware", "text"),
    "mode": ("Firewall mode", "mode"), "isSnort3Enabled": ("Snort engine", "snort_engine"),
    "serial_number": ("Serial number", "text"), "name": ("Device name", "text"),
    "isClustered": ("Clustering", "enabled"), "SAL_Config.isSALIntegrationEnabled": ("SAL integration", "enabled"),
    "timezone": ("Time zone", "text"), "complianceMode": ("Compliance mode", "enabled"),
    "unzonePassive": ("Unzoned passive interfaces", "enabled"), "defaultSwitch": ("Default switch", "text"),
    "SAL_Config.IP": ("SAL address", "text"), "SAL_Config.port": ("SAL port", "number"),
    "transferPackets": ("Packet transfer", "enabled"), "automatic application bypass": ("Application bypass", "number"),
    "automatic application bypass threshold": ("Application bypass threshold", "number"),
    "automatic_application_bypass": ("Application bypass", "number"),
    "automatic_application_bypass_threshold": ("Application bypass threshold", "number"),
    "defaultRouter": ("Default router reference", "reference"),
    "FTDDnsDiagnosticInterface": ("DNS diagnostic interface", "enabled"),
    "FTDDnsDomainLookupInterface": ("DNS lookup interfaces", "reference"),
    "FTDEnableDnsNameResolution": ("DNS name resolution", "enabled"),
    "NGFWTimeSynchMode": ("Time synchronization", "enabled"),
    "NGFWTimeSynchNTPServers": ("NTP servers", "list"),
    "dns servers": ("DNS servers", "list"), "ntp server": ("NTP servers", "list"),
    "raw_data.ntp": ("NTP servers", "list"), "ntp": ("NTP servers", "list"),
    "PixFailoverEnable": ("Configured failover", "enabled"), "failover enabled": ("Configured failover", "enabled"),
    "failover unit": ("Configured unit", "role"), "PixFailoverPixEnableLan": ("LAN failover", "enabled"),
    "PixFailoverStateEnableHttpRep": ("HTTP replication", "enabled"),
    "PixFailoverHoldTime": ("Hold time", "number"), "PixFailoverInterfaceTime": ("Interface time", "number"),
    "PixFailoverInterfaceHoldtime": ("Interface hold time", "number"), "PixFailoverTimeout": ("Failover timeout", "number"),
    "PixFailoverStandbyMgmtIpAddr": ("Standby management address", "text"),
    "PixLoggingSetupEnableLogging": ("Logging", "enabled"), "logging enabled": ("Logging", "enabled"),
    "PixLoggingSetupEnableStandby": ("Standby logging", "enabled"), "logging standby": ("Standby logging", "enabled"),
    "PixLoggingSetupEnableTimestamp": ("Timestamps", "enabled"), "logging timestamp": ("Timestamps", "enabled"),
    "PixLoggingSetupEnableTimestampRfc5424": ("RFC 5424 timestamps", "enabled"),
    "PixLoggingSetupFacility": ("Logging facility", "number"), "PixSyslogSvrLoggingQSize": ("Queue size", "number"),
    "logging trap": ("Trap severity", "severity"), "logging device-id": ("Device identifier", "text"),
    "logging emblem": ("Emblem", "enabled"), "logging permit-hostdown": ("Permit host down", "enabled"),
    "http server": ("HTTP server", "enabled"), "arp timeout": ("ARP timeout", "number"),
    "arp rate-limit": ("ARP rate limit", "number"), "arp permit-nonconnected": ("Permit nonconnected ARP", "enabled"),
}
_LINKS = {
    "PixFailoverLanActiveIpAddr": ("LAN", "active_ip"), "PixFailoverLanStandbyIpAddr": ("LAN", "standby_ip"),
    "PixFailoverLanSubnetMask": ("LAN", "mask"), "PixFailoverStateActiveIpAddr": ("State", "active_ip"),
    "PixFailoverStateStandbyIpAddr": ("State", "standby_ip"), "PixFailoverStateSubnetMask": ("State", "mask"),
}
_FIELDS = {
    "PixFailoverIntfName": "interface", "PixFailoverActiveIpAddr": "active_ip",
    "PixFailoverStandbyIpAddr": "standby_ip", "PixFailoverActiveMask": "mask",
    "PixFailoverIntfMonitored": "monitored", "PixFailoverActiveLinkLocalIPv6Addr": "active_ipv6",
    "PixFailoverStandbyLinkLocalIPv6Addr": "standby_ipv6", "PixFailoverActiveStandbyIPv6Addr": "standby_ipv6",
    "PixFailoverIntfAsrGroup": "asr_group", "PixSyslogMsgID": "message_id",
    "PixSyslogMsgSuppressed": "suppressed", "PixSyslogMsgLoggingLevel": "severity",
    "PixSnmpManagementStationIpAddr": "host", "PixSnmpManagementStationVersion": "version",
    "PixSnmpManagementStationUdpPort": "port", "PixSnmpHostMgmtIf": "management_interface",
    "PixSnmpManagementStationIfName": "interface_evidence",
}


def setting_presentation(category, key, value, *, fields=None, qualifier=None, label=None, visibility="primary"):
    """Return stable display metadata without interpreting formatted display text."""
    label, kind = _SCALARS.get(key, (label or key, "text"))
    entity = None
    data = {}
    if key in _LINKS:
        link, field = _LINKS[key]
        entity, data = "failover_link", {"link": link, field: value}
    elif fields is not None:
        entity = {"PixFailoverIntfMonitorTable": "interface_monitor",
                  "PixSyslogSetupMessageTable": "message_override",
                  "PixSnmpManagementStationTable": "snmp_station"}.get(key)
        data = {_FIELDS.get(k, k): v for k, v in fields.items()}
    elif key in {"logging host", "snmp host", "logging message"} and isinstance(value, dict):
        entity = {"logging host": "syslog_destination", "snmp host": "snmp_host",
                  "logging message": "message_override"}[key]
        data = value
    elif key == "AlertConfig" and isinstance(value, dict):
        if str(value.get("type", "")).casefold() == "syslog":
            entity = "syslog_destination"
            data = {k.removeprefix("syslog."): v for k, v in value.items() if k.startswith("syslog.")}
            data["enabled"] = value.get("enabled")
    elif key == "access_logging" and isinstance(value, dict):
        entity, data = "access_logging", value
    elif category == "Session Timeouts":
        kind = "duration"
        label = {
            "conn": "TCP connection",
            "half-closed": "Half-closed connection",
            "floating-conn": "Floating connection",
            "conn-holddown": "Connection hold-down",
            "xlate": "Translation",
            "pat-xlate": "PAT translation",
            "sunrpc": "Sun RPC",
            "mgcp": "MGCP",
            "mgcp-pat": "MGCP PAT",
            "sip_media": "SIP media",
            "sip-media": "SIP media",
            "sip_invite": "SIP invite",
            "sip-invite": "SIP invite",
            "sip_disconnect": "SIP disconnect",
            "sip-disconnect": "SIP disconnect",
            "tcp-proxy-reassembly": "TCP proxy reassembly",
            "igp stale-route": "IGP stale-route timeout",
            "igp-stale-route": "IGP stale-route timeout",
            "dcerpc": "DCE/RPC",
            "rpc": "RPC",
            "h323": "H.323",
            "h225": "H.225",
            "uauth": "User authentication",
        }.get(key, key.upper() if key in
              {"udp", "icmp", "sctp", "sip", "dns", "esp", "gre", "tcp"} else key)
    if entity in {"syslog_destination", "snmp_host"} and "address" in data:
        data = {**data, "host": data["address"]}
    return {"key": key, "label": label, "kind": kind, "entity": entity, "fields": data,
            "qualifier": qualifier, "visibility": visibility}
