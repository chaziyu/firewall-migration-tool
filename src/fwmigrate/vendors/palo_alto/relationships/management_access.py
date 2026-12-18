"""Configured interface management services, not live reachability."""

from collections import defaultdict
from typing import Any

from ..source_model import pan_scope_identity


class InterfaceManagementAccess:
    """Use only a unique profile in the interface's own source scope."""

    def __init__(self, profiles):
        self._profiles = defaultdict(list)
        for profile in profiles:
            if profile.name:
                scope = pan_scope_identity(profile.scope) if profile.scope else "<unscoped>"
                self._profiles[(scope, profile.name)].append(profile)

    def fields(self, source) -> dict[str, Any]:
        if source is None:
            return {"interface_management_access": "Unknown"}
        if not source.management_profile:
            return {"interface_management_access": "Not configured"}
        scope = pan_scope_identity(source.scope) if source.scope else "<unscoped>"
        matches = self._profiles.get((scope, source.management_profile), ())
        if len(matches) != 1:
            return {
                "interface_management_access": "Unknown",
                "management_profile_resolution": "Ambiguous" if matches else "Unresolved",
            }
        profile = matches[0]
        preferred = ("https", "http", "ssh", "ping", "snmp", "telnet")
        enabled = {name for name, value in profile.protocols.items()
                   if str(value).strip().lower() in {"yes", "true", "1"}}
        protocols = [name.upper() for name in preferred if name in enabled]
        protocols.extend(name.upper() for name in sorted(enabled.difference(preferred)))
        return {
            "interface_management_access": ", ".join(protocols) if protocols else "None enabled",
            "management_profile_resolution": "Resolved",
            "management_access_protocols": profile.protocols,
            "management_permitted_ips": profile.permitted_ips,
        }
