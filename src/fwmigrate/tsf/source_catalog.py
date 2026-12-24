"""Categorize indexed TSF sources without opening diagnostic logs."""

from pathlib import PurePosixPath

_SOURCES = {
    "GlobalProtect": ("show_log_globalprotect.txt", "gpsvc.log", "authd.log", "useridd.log"),
    "IPsec VPN": ("show_vpn_ike-sa.txt", "show_vpn_ipsec-sa.txt", "show_vpn_flow.txt", "ikemgr.log"),
    "Network & Routing": ("show_interface_all.txt", "show_routing_route.txt", "routed.log"),
    "HA & Failover": ("show_high-availability_all.txt", "ha_agent.log"),
    "System Resources": ("show_system_resources.txt", "show_system_disk-space.txt", "show_log_system.txt"),
    "Configuration Changes": ("show_log_config.txt", "configd.log"),
}
_BY_NAME = {name: category for category, names in _SOURCES.items() for name in names}
_EMBEDDED = {
    "GlobalProtect": ("show log globalprotect",),
    "IPsec VPN": ("show vpn ike-sa", "show vpn ipsec-sa", "show vpn flow"),
    "Network & Routing": ("show interface all", "show routing route"),
    "HA & Failover": ("show high-availability all", "show high-availability state-synchronization"),
    "System Resources": ("show system info", "show system resources", "show system disk-space", "show log system"),
    "Configuration Changes": ("show log config",),
}
_SHORTCUTS = {
    "GlobalProtect": {"tab": "globalprotect"},
    "IPsec VPN": {"tab": "evidence", "names": ("ikemgr.log", "show_vpn_ipsec-sa.txt")},
    "Network & Routing": {"tab": "evidence", "names": ("routed.log", "show_routing_route.txt")},
    "HA & Failover": {"tab": "evidence", "names": ("ha_agent.log", "show_high-availability_all.txt")},
    "System Resources": {"tab": "evidence", "names": ("show_log_system.txt",)},
    "Configuration Changes": {"tab": "config"},
}


def source_category(path):
    return _BY_NAME.get(PurePosixPath(path).name.lower(), "Other")


def build_source_catalog(index, health_rows=(), capture_info=None):
    """Report presence separately from inspected evidence and unknown coverage."""
    inspected = {row.get("Source") for row in health_rows if row.get("Source")}
    groups = {category: {"files": [], "total": 0, "present": set()} for category in _SOURCES}
    for entry in sorted(index.file_index.values(), key=lambda item: item.rel_path):
        name = PurePosixPath(entry.rel_path).name.lower()
        category = _BY_NAME.get(name)
        if category:
            group = groups[category]
            group["total"] += 1
            group["present"].add(name)
            if len(group["files"]) >= 50:
                continue
            checkpoints = getattr(index, "_tsf_log_index", None)
            observed = checkpoints.observed_range(entry.rel_path) if checkpoints else None
            group["files"].append({"path": entry.rel_path, "name": name,
                                     "status": "Unsupported" if not getattr(entry, "is_text", True) else
                                     "Inspected" if entry.rel_path in inspected else "Unscanned",
                                     "observed_range": observed})
    result = []
    for category, group in groups.items():
        shortcut = _SHORTCUTS[category]
        path = next((file["path"] for name in shortcut.get("names", ())
                     for file in group["files"] if file["name"] == name and file["status"] != "Unsupported"), "")
        embedded = [capture for capture in (capture_info or {}).get("captures", ())
                    if capture["command"] in _EMBEDDED[category]]
        scenario_name = {"globalprotect": "show_log_globalprotect.txt", "config": "show_log_config.txt"}.get(shortcut["tab"])
        enabled = bool(path) if shortcut["tab"] == "evidence" else any(
            file["name"] == scenario_name and file["status"] != "Unsupported" for file in group["files"])
        result.append({"category": category, "total": group["total"], "files": group["files"],
                       "omitted": max(0, group["total"] - 50),
                       "embedded": embedded, "capture_scan": "Unscanned" if capture_info is None else
                       "Partial" if capture_info["skipped"] else "Scanned",
                       "shortcut": {"tab": shortcut["tab"], "path": path, "enabled": enabled,
                                    "query": "error,failed,warning" if shortcut["tab"] == "evidence" else ""},
                       "missing": [name for name in _SOURCES[category] if name not in group["present"]]})
    return result
