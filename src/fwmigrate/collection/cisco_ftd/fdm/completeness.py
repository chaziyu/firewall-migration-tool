"""Collection coverage and completeness evaluation for Cisco FDM native exports."""

from ...contracts import CollectionPart, CollectionStatus

_COVERAGE_FAMILIES = (
    ("network_objects", ("networkobject", "host", "network", "range", "fqdn", "networkobjectgroup")),
    ("service_objects", ("portobject", "tcpportobject", "udpportobject", "protocolportobject", "portobjectgroup")),
    ("access_control", ("accesspolicy", "accessrule", "defaultaction")),
    ("nat", ("natpolicy", "manualnatrule", "autonatrule", "ftdnatpolicy")),
    ("interfaces", ("physicalinterface", "subinterface", "vlaninterface", "bridgegroupinterface", "etherchannelinterface")),
    ("security_zones", ("securityzone",)),
    ("routing", ("staticroute", "virtualrouter", "ospf", "bgp")),
    ("applications", ("application", "applicationfilter")),
    ("inspection", ("intrusionpolicy", "filepolicy", "urlfiltering", "sslpolicy")),
    ("vpn", ("s2svpn", "ravpn", "ikepolicy", "ipsecproposal")),
    ("management", ("devicesettings", "dhcpserver", "systeminfo", "ntp", "dns")),
)


def evaluate_fdm_completeness(records, *, stages_ok=True):
    """Evaluate native FDM export record coverage and build CollectionPart summaries."""
    if not isinstance(records, list) or not records:
        parts = [CollectionPart("native_records", "EMPTY", False, 0, "EMPTY_EXPORT")]
        return CollectionStatus.FAILED, parts, ("native_records: export contained no configuration records",)

    type_counts = {}
    for record in records:
        if isinstance(record, dict):
            rec_type = str(record.get("type") or "unknown").casefold()
            type_counts[rec_type] = type_counts.get(rec_type, 0) + 1

    parts = [CollectionPart("native_records", "SUCCESS", stages_ok, len(records))]
    for family, tokens in _COVERAGE_FAMILIES:
        count = sum(
            cnt for rec_type, cnt in type_counts.items()
            if any(token in rec_type for token in tokens)
        )
        status = "SUCCESS" if count > 0 else "EMPTY"
        parts.append(CollectionPart(f"fdm/{family}", status, True, count))

    status = CollectionStatus.SUCCESS if stages_ok else CollectionStatus.PARTIAL
    warnings = tuple(f"{part.name}: collection incomplete" for part in parts if not part.complete)
    return status, parts, warnings
