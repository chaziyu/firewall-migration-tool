"""Resolve configured host-inbound allowances from cached effective zone objects.

Interface host-inbound configuration overrides zone configuration. Retain
symbolic 'all' and exclusions; this is not a reachability or service-state check.
See Juniper SRX Getting Started - Configure Management Access and the
system-services (Security Zones Host Inbound Traffic) CLI reference.
"""

from collections import defaultdict


class HostInboundIndex:
    def __init__(self, objects, inheritance_view):
        self._zones = defaultdict(list)
        self._all_zones = defaultdict(list)
        self._issues = {item.get("context") for item in inheritance_view.get("issues", ())}
        self._interfaces = set()
        for row in objects:
            scope = row.get("context")
            attributes = row.get("attributes") or {}
            if row.get("object_type") == "interface":
                name = row.get("name")
                self._interfaces.add((scope, name))
                self._interfaces.update((scope, f"{name}.{unit}") for unit in attributes.get("units", {}))
            if row.get("object_type") != "security-zone":
                continue
            for interface in attributes.get("interfaces", ()):
                if interface == "all":
                    self._all_zones[scope].append(row)
                else:
                    self._zones[(scope, interface)].append(row)
            for interface in attributes.get("interface_host_inbound", {}):
                bucket = self._zones[(scope, interface)]
                if row not in bucket:
                    bucket.append(row)

    @staticmethod
    def _describe(values, exclusions):
        excluded = set(exclusions)
        return [f"all except {', '.join(exclusions)}" if value == "all" and exclusions else value
                for value in values if value not in excluded]

    def for_interface(self, scope, name):
        empty = {"management_access": None, "host_inbound_origin": "Unverified",
                 "host_inbound_protocols": None}
        if (scope, name) not in self._interfaces or scope in self._issues or self._all_zones.get(scope):
            return empty
        zones = self._zones.get((scope, name), ())
        if len(zones) != 1:
            return empty
        zone = zones[0]
        attributes = zone.get("attributes") or {}
        override = (attributes.get("interface_host_inbound") or {}).get(name, {})
        if attributes.get("disabled_host_inbound"):
            return empty
        if override:
            services = override.get("system_services", ())
            exclusions = override.get("system_services_exclusions", ())
            protocols = override.get("protocols", ())
            protocol_exclusions = override.get("protocols_exclusions", override.get("protocol_exclusions", ()))
            origin = "Interface override"
        else:
            services = attributes.get("host_inbound_system_services", ())
            exclusions = attributes.get("host_inbound_system_services_exclusions", ())
            protocols = attributes.get("host_inbound_protocols", ())
            protocol_exclusions = attributes.get("host_inbound_protocol_exclusions", ())
            origin = "Zone"
        return {"management_access": self._describe(services, exclusions),
                "host_inbound_protocols": self._describe(protocols, protocol_exclusions),
                "host_inbound_origin": f"{origin}: {zone.get('name')}"}
