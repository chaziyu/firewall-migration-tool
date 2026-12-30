"""FortiOS built-in reference recognition used by the core resolver."""

from __future__ import annotations

from collections.abc import Iterable

from ...fortios.predefined_services import is_predefined_service_reference


_BUILTIN_PROFILE_KINDS = frozenset({
    "av_profile",
    "ips_sensor",
    "webfilter_profile",
    "dnsfilter_profile",
    "application_list",
    "ssl_ssh_profile",
    "file_filter_profile",
    "emailfilter_profile",
    "voip_profile",
    "waf_profile",
})
_BUILTIN_PROFILE_NAMES = frozenset({
    "default", "all", "certificate-inspection", "no-inspection",
    "deep-inspection", "custom-deep-inspection", "wifi-default",
    "flow-monitor-default", "monitor-all", "sniffer-profile",
    "g-default", "g-wifi-default", "read-only", "block-high-risk",
    "g-block-high-risk", "scan", "av-monitor", "high-security",
    "web-filter-flow",
})
_BUILTIN_MONITORS = frozenset({"ping", "tcp", "udp", "http", "https"})


def implicit_reference_kind(
    name: str,
    kinds: Iterable[object],
):
    """Return the established FortiOS built-in kind for this exact query."""
    kinds = tuple(kinds)
    by_value = {getattr(kind, "value", kind): kind for kind in kinds}

    def selected(value: str):
        if value in by_value:
            return by_value[value]
        if not kinds:
            return None
        try:
            return type(kinds[0])(value)
        except (TypeError, ValueError):
            return value

    if "admin_profile" in by_value and name in {"super_admin", "super_admin_readonly"}:
        return selected("admin_profile")

    if "ldb_monitor" in by_value and name.lower() in _BUILTIN_MONITORS:
        return selected("ldb_monitor")

    for kind in kinds:
        if getattr(kind, "value", kind) in _BUILTIN_PROFILE_KINDS and name in _BUILTIN_PROFILE_NAMES:
            return kind

    if "service" in by_value or "service_group" in by_value:
        if is_predefined_service_reference(name):
            return selected("service")

    if "schedule" in by_value or "schedule_group" in by_value:
        if name.lower() == "always":
            return selected("schedule")

    if "address6" in by_value and name.lower() in {"all", "all6"}:
        return by_value["address6"]

    if "multicast_address" in by_value and name.lower() in {"any", "all"}:
        return by_value["multicast_address"]

    if "address" in by_value or "address_group" in by_value:
        if name.lower() in {"all", "all6"}:
            return selected("address")

    if "interface" in by_value or "zone" in by_value or "sdwan_zone" in by_value:
        if name.lower() == "any":
            return selected("interface")

    return None


__all__ = ["implicit_reference_kind"]
