"""Classify the evidence actually projected from known backup resource types."""

_PARTIAL = {
    "VMSAccessControlRule", "VMSInterface", "VMSPlatformSetting", "VMSPolicySettings", "VPNPolicy", "VPNPeer",
    "FilesMalwareSettings", "SSLPolicySettings", "URLObject", "NetworkDiscovery", "GeolocationConfiguration",
    "URLReputation",
    "IntrusionLayer", "IntrusionPDL", "UnassignedFirewallRule",
}
_LISTS = {"IPListObject", "DNSListObject", "URLListObject"}


def native_status(item):
    kind = item.source_attributes.get("resource_type")
    if kind in _PARTIAL:
        return "partial-native-resource"
    if kind in {"RuleClassification", "PKI_ExternalCA", "SHAListObject"}:
        return "native-metadata-only"
    if kind == "FileList":
        data = item.raw_extra
        if data.get("files_count") == 0 and data.get("lists_count") == 0:
            return "native-empty-source"
        return "native-metadata-only"
    if kind in _LISTS:
        state = item.raw_extra.get("source_state")
        if state == "EMPTY":
            return "native-empty-source"
        if state in {"ABSENT", "NULL"}:
            return "native-source-unavailable"
        return "partial-native-resource"
    return "unsupported-native-resource"
