"""Selected HA and management configuration evidence, never effective access."""

from collections import defaultdict
from hashlib import sha256
from shlex import split

from .identity import _trusted_hosts

from .address_presentation import address_object_id
from .object_relationships import fortigate_owner_id, pan_scope_key, source_identity_key
from .policy_relationships import _edge, _fg_resolve
from .route_relationships import pan_interface_id


def pan_management_id(profile):
    return address_object_id(("palo_alto", "management-profile", *source_identity_key(profile)))


def heartbeat_pairs(value):
    """FortiOS hbdev is a sequence of interface/priority pairs."""
    try:
        tokens = split(value or "")
    except ValueError:
        return []
    pairs = []
    i = 0
    while i < len(tokens):
        name = tokens[i]
        i += 1
        priority = None
        if i < len(tokens) and tokens[i].isdigit():
            priority = tokens[i]
            i += 1
        pairs.append((name, priority))
    return pairs


def _one(items, identity, object_id):
    matches = [item for i, item in enumerate(items) if identity(item, i) == object_id]
    if len(matches) != 1:
        raise ValueError("Configuration relationship owner unavailable or ambiguous")
    return matches[0]


def fortigate_system_relationships(config, index, section, object_id):
    from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind as K

    interface_ids = {id(item): fortigate_owner_id("interfaces", item, i) for i, item in enumerate(config.network.interfaces)}
    interface_names = defaultdict(list)
    for iface in config.network.interfaces:
        interface_names[iface.name].append(iface)
    edges = []
    if section == "ha_config":
        owner = _one(config.system.ha_settings, lambda item, i: fortigate_owner_id(section, item, i), object_id)
        assignments = [
            *[("Heartbeat interfaces", "hbdev", name, "Configured priority: " + priority if priority is not None else "Priority not reported")
              for name, priority in heartbeat_pairs(owner.hbdev)],
            *[("Monitored interfaces", "monitor", name, None) for name in owner.monitor],
            *[("Remote link monitoring", "pingserver_monitor_interface", name, None) for name in owner.pingserver_monitor_interface],
            *[("Reserved management interfaces", "ha_mgmt_interfaces", item.interface,
               "Configured reservation; status: " + str(owner.ha_mgmt_status or "not reported"))
              for item in owner.ha_mgmt_interfaces if item.interface],
        ]
        for category, field, name, reason in assignments:
            # HA is device-level; a globally unique interface name is safe to
            # associate, but duplicate names across VDOMs are not guessed.
            hits = interface_names.get(name, ())
            status = "resolved" if len(hits) == 1 else "ambiguous" if hits else "unresolved"
            target = dict(id=interface_ids[id(hits[0])], section="interfaces") if len(hits) == 1 else None
            edges.append(_edge(object_id, category, field, name, status, target, reason,
                               hits[0].vdom if len(hits) == 1 else owner.vdom))
        return edges

    owner = _one(config.network.interfaces, lambda item, i: fortigate_owner_id("interfaces", item, i), object_id)
    if not owner.vdom:
        return edges
    for i, rule in enumerate(config.firewall.local_in_policies):
        if rule.vdom != owner.vdom:
            continue
        for name in rule.intf:
            if name == "any":
                status, reason = "reported", "Explicit any-interface selector; effective applicability not evaluated"
            elif name == owner.name:
                status, resolved, reason = _fg_resolve(index, rule, name, (K.INTERFACE, K.ZONE))
                if status == "resolved" and resolved is not owner:
                    continue
            else:
                continue
            identity = fortigate_owner_id("local_in_policies", rule, i)
            detail = " · ".join(str(v) for v in (reason, rule.address_family, rule.action, rule.status) if v)
            edges.append(_edge(identity, "Local-in policy references", "intf", str(rule.policy_id), status,
                               dict(id=identity, section="local_in_policies") if status == "resolved" else None,
                               detail, owner.vdom, incoming_to=object_id))
    # Administrator scope is an association, not a direct interface binding.
    for i, admin in enumerate(config.system.administrators):
        if owner.vdom not in admin.vdoms:
            continue
        identity = "identity-" + sha256(f"administrators:{i}".encode()).hexdigest()[:32]
        host_summary, hosts = _trusted_hosts(admin)
        reason = "Explicit administrator VDOM assignment; not an interface access grant"
        reason += " · Trusted hosts: " + host_summary
        if hosts:
            reason += " (" + ", ".join(hosts) + ")"
        edges.append(_edge(identity, "Administrator scope associations", "vdoms", admin.name, "reported",
                           dict(id=identity, section="administrators"), reason,
                           owner.vdom, incoming_to=object_id))
    return edges


def palo_alto_management_relationships(config, index, section, object_id):
    interfaces = (*config.network.interfaces, *config.network.interface_units)
    profiles = config.network.management_profiles
    by_location = defaultdict(list)
    for item in profiles:
        by_location[item.source_path, pan_scope_key(item.scope), item.name].append(item)

    def resolve(iface):
        name = iface.management_profile
        if not name:
            return "unverified", None
        hits = index.candidates("interface-management-profile", name, iface.scope)
        if len(hits) != 1:
            return ("ambiguous" if hits else "unresolved"), None
        hit = hits[0]
        matches = by_location[hit.source_path, pan_scope_key(hit.scope), name]
        return ("resolved", matches[0]) if len(matches) == 1 else ("ambiguous" if matches else "unverified", None)

    if section == "management_profiles":
        profile = _one(profiles, lambda item, _: pan_management_id(item), object_id)
        edges = []
        identity_counts = defaultdict(int)
        for iface in interfaces:
            identity_counts[pan_interface_id(iface)] += 1
        for iface in interfaces:
            status, target = resolve(iface)
            if target is not profile:
                continue
            identity = pan_interface_id(iface)
            edges.append(_edge(identity, "Referencing interfaces", "management_profile", iface.name or "Unnamed interface",
                               status, dict(id=identity, section="interface_topology") if identity_counts[identity] == 1 else None,
                               "Explicit configured management profile assignment", pan_scope_key(iface.scope), incoming_to=object_id))
        return edges

    iface = _one(interfaces, lambda item, _: pan_interface_id(item), object_id)
    if not iface.management_profile:
        return []
    status, profile = resolve(iface)
    return [_edge(object_id, "Interface management profile", "management_profile", iface.management_profile, status,
                  dict(id=pan_management_id(profile), section="management_profiles") if profile is not None else None,
                  "Configured assignment; access is not evaluated", pan_scope_key(iface.scope))]
