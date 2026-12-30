"""Overlap-aware central SNAT, DNAT/VIP, and NAT-to-policy linking."""
from dataclasses import replace
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import re

from ..models import digest
from .context import unsupported_fields
from .match_overlap import (OverlapResult, nat_affects_policy, nat_rules_overlap, resolve_address_set,
                            address_sets_overlap, zones_overlap)
from .source_scope import identity, in_scope


def _resolve_snat_pool_range(ctx, spec: str) -> tuple[str, str] | None:
    try:
        addr = str(IPv4Address(spec))
        return addr, addr
    except ValueError:
        pass
    matches = [obj for obj in ctx.source.objects.addresses if in_scope(obj, ctx.scope) and obj.name == spec and not obj.raw_extra]
    if len(matches) != 1:
        return None
    obj = matches[0]
    if obj.ip_netmask is not None:
        try:
            net = IPv4Network(obj.ip_netmask, strict=False)
            return str(net.network_address), str(net.broadcast_address)
        except ValueError:
            return None
    if obj.ip_range is not None and "-" in obj.ip_range:
        parts = obj.ip_range.split("-")
        if len(parts) == 2:
            try:
                start, end = IPv4Address(parts[0]), IPv4Address(parts[1])
                if start <= end:
                    return str(start), str(end)
            except ValueError:
                return None
    return None


def _resolve_dnat_mapped_host(ctx, spec: str) -> str | None:
    matches = [obj for obj in ctx.source.objects.addresses if in_scope(obj, ctx.scope) and obj.name == spec]
    if any(obj.name == spec and in_scope(obj, ctx.scope) for obj in ctx.source.objects.address_groups):
        return None
    if not matches:
        try:
            return str(IPv4Address(spec))
        except (ValueError, TypeError):
            return None
    if len(matches) == 1 and not matches[0].raw_extra and matches[0].ip_netmask is not None and matches[0].ip_range is None:
        try:
            net = IPv4Network(matches[0].ip_netmask, strict=False)
            if net.prefixlen == 32:
                return str(net.network_address)
        except ValueError:
            return None
    return None


def _resolve_dnat_ports(ctx, obj, translation) -> tuple[dict[str, str], list[str]]:
    reasons: list[str] = []
    if translation is None:
        return {}, reasons
    tport = translation.translated_port
    if obj.service in {None, "any"} and tport is None:
        return {"portforward": "disable"}, reasons
    if obj.service in {None, "any"} or tport is None:
        reasons.append("Port-forwarded DNAT requires both an explicit single TCP/UDP service and a translated_port.")
        return {"portforward": "disable"}, reasons
    services = [s for s in ctx.source.objects.services if in_scope(s, ctx.scope) and s.name == obj.service]
    if len(services) != 1 or services[0].raw_extra or (services[0].tcp is None) == (services[0].udp is None):
        reasons.append("Port-forwarded DNAT requires one explicit single-protocol TCP/UDP service object.")
        return {"portforward": "disable"}, reasons
    proto = "tcp" if services[0].tcp is not None else "udp"
    branch = getattr(services[0], proto)
    if branch.source_port is not None or branch.raw_extra or branch.override is not None:
        reasons.append("Port-forwarded DNAT does not support service source-port or overrides.")
        return {"portforward": "disable"}, reasons
    if not branch.port or not re.fullmatch(r"\d+(?:-\d+)?", branch.port):
        reasons.append("Port-forwarded DNAT requires a single port or contiguous port range.")
        return {"portforward": "disable"}, reasons
    mapped_str = str(tport).strip()
    if not re.fullmatch(r"\d+(?:-\d+)?", mapped_str):
        reasons.append("Port-forwarded DNAT requires a valid translated port or contiguous port range.")
        return {"portforward": "disable"}, reasons
    widths = []
    for expr in (branch.port, mapped_str):
        nums = [int(n) for n in expr.split("-")]
        if any(not 1 <= n <= 65535 for n in nums) or nums[0] > nums[-1]:
            reasons.append("Port-forwarded DNAT port range is out of bounds.")
            return {"portforward": "disable"}, reasons
        widths.append(nums[-1] - nums[0])
    if widths[0] != widths[1]:
        reasons.append("DNAT external and mapped port ranges must have equal widths; other translation semantics require review.")
        return {"portforward": "disable"}, reasons
    return {"portforward": "enable", "protocol": proto, "extport": branch.port, "mappedport": mapped_str}, reasons


def plan_dnat(ctx, obj, seen_vips):
    """Build VIP + mapped host items for a PAN-OS destination NAT rule."""
    reasons = unsupported_fields(obj, {"from_zones", "to_zones", "source", "destination", "service", "disabled", "destination_translation"})
    translation = obj.destination_translation
    if (obj.source_translation is not None or obj.dynamic_destination_translation is not None
            or obj.disabled != "no" or obj.source != ["any"] or obj.rulebase_position not in {None, "local"}):
        reasons.append("DNAT requires active rule, unrestricted source, no mixed SNAT, and local ordering.")
    if ctx.options.profile.get("nat_mode") != "central" or ctx.options.profile.get("traffic_baseline") != "empty":
        reasons.append("DNAT requires explicit central NAT and an empty target traffic baseline.")
    arp = ctx.options.profile.get("vip_arp_reply")
    if arp not in {"enable", "disable"}:
        reasons.append("Choose explicit VIP proxy ARP behavior for the destination network.")
    if translation is None or translation.dns_rewrite is not None or translation.raw_extra:
        reasons.append("DNS-rewriting and unknown DNAT settings remain manual.")
    port_settings, port_reasons = _resolve_dnat_ports(ctx, obj, translation)
    reasons.extend(port_reasons)
    _, address_deps, errors = ctx.resolve(obj, "destination", obj.destination, ("address", "address_group"))
    reasons.extend(errors)
    external = [a for a in ctx.source.objects.addresses if identity(a, "address") in address_deps]
    public, mapped = "", ""
    try:
        if len(external) != 1 or len(obj.destination or ()) != 1 or not external[0].ip_netmask:
            raise ValueError
        network = IPv4Network(external[0].ip_netmask)
        if network.prefixlen != 32:
            raise ValueError
        public = str(network.network_address)
        mapped = _resolve_dnat_mapped_host(ctx, getattr(translation, "translated_address", None)) or ""
        if not mapped or public == mapped:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        reasons.append("DNAT requires one explicit public IPv4 host object and a distinct mapped IPv4 host.")
    zones = [z for z in ctx.source.network.zones if in_scope(z, ctx.scope) and z.name in (obj.from_zones or ())]
    ingress = ""
    _, zone_deps, errors = ctx.resolve(obj, "from_zones", obj.from_zones, ("zone",))
    reasons.extend(errors)
    if len(zones) != 1 or len(zones[0].members or ()) != 1 or obj.to_zones != obj.from_zones:
        reasons.append("DNAT original zones must be one identical ingress zone with one mapped interface.")
    else:
        ingress = ctx.options.interfaces.get(zones[0].members[0], "")
        if not ingress:
            reasons.append("DNAT ingress interface mapping is required.")
    vip_sig = (ingress, public, port_settings.get("protocol", ""), port_settings.get("extport", ""))
    if public and ingress:
        if vip_sig in seen_vips:
            reasons.append("Colliding DNAT VIP external IP/port mapping requires manual disambiguation.")
        seen_vips.add(vip_sig)
    name = "dnat_" + digest(identity(obj, "nat"))[:12]
    host = ctx.item(obj, "dnat_address", "firewall address", {"type": "ipmask", "subnet": (mapped, "255.255.255.255")} if mapped else {},
                    reasons=reasons, target_name=name + "_host")
    settings = {"type": "static-nat", "status": "enable", "nat-source-vip": "disable", **port_settings}
    if public:
        settings["extip"] = public
    if mapped:
        settings["mappedip"] = mapped
    if ingress:
        settings.update({"extintf": ingress, "srcintf-filter": (ingress,)})
    if arp in {"enable", "disable"}:
        settings["arp-reply"] = arp
    vip = ctx.item(obj, "nat", "firewall vip", settings, (*address_deps, *zone_deps, host.key), reasons, target_name=name)
    return [host, vip]


def plan_bidirectional_static_nat(ctx, obj, seen_vips, number):
    """Build paired VIP + one-to-one IP pool + central SNAT for bidirectional 1:1 static NAT."""
    reasons = unsupported_fields(obj, {"from_zones", "to_zones", "source", "destination", "service", "disabled", "source_translation"})
    translation = obj.source_translation
    if (obj.destination_translation is not None or obj.dynamic_destination_translation is not None
            or obj.disabled != "no" or obj.service != "any" or obj.rulebase_position not in {None, "local"}):
        reasons.append("Bidirectional 1:1 NAT requires active rule, unrestricted service, no mixed DNAT, and local ordering.")
    if ctx.options.profile.get("nat_mode") != "central" or ctx.options.profile.get("traffic_baseline") != "empty":
        reasons.append("Bidirectional 1:1 NAT requires explicit central NAT and an empty target traffic baseline.")
    arp = ctx.options.profile.get("vip_arp_reply")
    if arp not in {"enable", "disable"}:
        reasons.append("Choose explicit VIP proxy ARP behavior for bidirectional 1:1 NAT.")
    if ctx.options.profile.get("pool_return_routing") != "confirmed":
        reasons.append("Confirm return routing for the translated 1:1 IP pool.")
    if translation is None or translation.raw_extra or getattr(translation, "bi_directional", None) != "yes":
        reasons.append("Bidirectional 1:1 NAT requires explicit bi_directional=yes.")

    _, src_deps, src_errs = ctx.resolve(obj, "source", obj.source, ("address", "address_group"))
    reasons.extend(src_errs)
    src_objs = [a for a in ctx.source.objects.addresses if identity(a, "address") in src_deps]
    orig_ip, trans_ip = "", ""
    try:
        if len(src_objs) != 1 or len(obj.source or ()) != 1 or not src_objs[0].ip_netmask:
            raise ValueError
        net = IPv4Network(src_objs[0].ip_netmask, strict=False)
        if net.prefixlen != 32:
            raise ValueError
        orig_ip = str(net.network_address)
        trans_ip = _resolve_dnat_mapped_host(ctx, getattr(translation, "translated_address", None)) or ""
        if not trans_ip or orig_ip == trans_ip:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        reasons.append("Bidirectional 1:1 NAT requires one explicit IPv4 host source object and a distinct translated IPv4 host.")

    dst_vals, dst_deps, dst_errs = ctx.resolve(obj, "destination", getattr(obj, "destination"), ("address", "address_group"))
    reasons.extend(dst_errs)

    from_zones = [z for z in ctx.source.network.zones if in_scope(z, ctx.scope) and z.name in (obj.from_zones or ())]
    to_zones = [z for z in ctx.source.network.zones if in_scope(z, ctx.scope) and z.name in (obj.to_zones or ())]
    _, fz_deps, fz_errs = ctx.resolve(obj, "from_zones", obj.from_zones, ("zone",))
    _, tz_deps, tz_errs = ctx.resolve(obj, "to_zones", obj.to_zones, ("zone",))
    reasons.extend((*fz_errs, *tz_errs))

    src_if = ""
    dst_if = ""
    if len(from_zones) != 1 or len(from_zones[0].members or ()) != 1 or from_zones[0].members[0] not in ctx.options.interfaces:
        reasons.append("Bidirectional 1:1 NAT requires one explicit source zone with one mapped interface.")
    else:
        src_if = ctx.options.interfaces[from_zones[0].members[0]]
    if len(to_zones) != 1 or len(to_zones[0].members or ()) != 1 or to_zones[0].members[0] not in ctx.options.interfaces:
        reasons.append("Bidirectional 1:1 NAT requires one explicit destination zone with one mapped interface.")
    else:
        dst_if = ctx.options.interfaces[to_zones[0].members[0]]
    if src_if and dst_if and src_if == dst_if:
        reasons.append("Bidirectional 1:1 NAT source and destination interfaces must be distinct.")

    vip_sig = (dst_if, trans_ip, "", "")
    if trans_ip and dst_if:
        if vip_sig in seen_vips:
            reasons.append("Colliding bidirectional NAT VIP external IP mapping requires manual disambiguation.")
        seen_vips.add(vip_sig)

    base_name = "bi_" + digest(identity(obj, "nat"))[:12]
    vip_settings = {
        "type": "static-nat",
        "status": "enable",
        "nat-source-vip": "enable",
        "portforward": "disable",
        **({"extip": trans_ip} if trans_ip else {}),
        **({"mappedip": orig_ip} if orig_ip else {}),
        **({"extintf": dst_if, "srcintf-filter": (dst_if,)} if dst_if else {}),
        **({"arp-reply": arp} if arp in {"enable", "disable"} else {}),
    }
    vip_key = identity(obj, "nat") + ":vip"
    from ..models import FGPlannedItem
    vip = FGPlannedItem(
        vip_key, "nat", ctx.item(obj, "nat", "firewall vip").source_scope, obj.name or "unnamed", obj.source_path,
        base_name + "_vip", ctx.options.vdom, "firewall vip",
        tuple((k, tuple(str(x) for x in (v if isinstance(v, (list, tuple)) else (v,)))) for k, v in vip_settings.items()),
        tuple(dict.fromkeys((*src_deps, *tz_deps))), tuple(dict.fromkeys(reasons)),
    )
    pool = ctx.item(
        obj, "ip_pool", "firewall ippool",
        {"type": "one-to-one", "startip": trans_ip, "endip": trans_ip, "arp-reply": arp if arp in {"enable", "disable"} else "disable"} if trans_ip else {},
        reasons=reasons, target_name=base_name + "_pool",
    )
    snat_settings = {
        "orig-addr": (src_objs[0].name,) if src_objs else (),
        "dst-addr": dst_vals,
        "srcintf": (src_if,) if src_if else (),
        "dstintf": (dst_if,) if dst_if else (),
        "nat": "enable",
        "status": "enable",
        **({"nat-ippool": pool.target_name} if trans_ip else {}),
    }
    if src_objs:
        snat_settings["orig-addr"] = (ctx.name(src_objs[0]),)
    snat = ctx.item(
        obj, "nat", "firewall central-snat-map", snat_settings,
        (*src_deps, *dst_deps, *fz_deps, *tz_deps, pool.key, vip.key), reasons, target_name=str(number),
    )
    return [vip, pool, snat]


def _block_overlapping_vips(items):
    """VIP lookup is not PAN-OS first-match NAT ordering; block both overlapping endpoints."""
    buckets = {}
    blocked = set()
    for item in items:
        if item.section != "firewall vip":
            continue
        settings = dict(item.settings)
        extip = settings.get("extip", ("",))[0]
        ingress = settings.get("extintf", ("",))[0]
        if not extip or not ingress:
            continue
        protocol, start, end = "*", 1, 65535
        if settings.get("portforward") == ("enable",):
            protocol = settings.get("protocol", ("*",))[0]
            expr = settings.get("extport", ("",))[0]
            try:
                ports = [int(value) for value in expr.split("-")]
                if len(ports) not in {1, 2} or not 1 <= ports[0] <= ports[-1] <= 65535:
                    raise ValueError
                start, end = ports[0], ports[-1]
            except ValueError:
                protocol, start, end = "*", 1, 65535
        bucket = buckets.setdefault((extip, ingress), [])
        for other_key, other_protocol, other_start, other_end in bucket:
            if (protocol == "*" or other_protocol == "*" or protocol == other_protocol) and max(start, other_start) <= min(end, other_end):
                blocked.update((item.key, other_key))
        bucket.append((item.key, protocol, start, end))
    reason = "Overlapping DNAT VIP external IP/interface/protocol/port ranges require explicit precedence review."
    return [replace(item, reasons=tuple(dict.fromkeys((*item.reasons, reason)))) if item.key in blocked else item
            for item in items]


def plan_nat(ctx):
    rules = [r for r in ctx.source.nat.rules if in_scope(r, ctx.scope)]
    result = []
    active_snat = []
    seen_vips = set()
    for number, obj in enumerate(rules, 1):
        if obj.disabled == "yes":
            result.append(ctx.item(obj, "inactive_nat", "", disposition="BLOCK", reasons=(
                "Explicitly disabled source NAT rule retained as inactive evidence; no target activation or traffic dependency.",)))
            continue
        if obj.destination_translation is not None:
            result.extend(plan_dnat(ctx, obj, seen_vips))
            continue
        translation = obj.source_translation
        if translation is not None and getattr(translation, "translation_type", None) == "static-ip" and getattr(translation, "bi_directional", None) == "yes":
            result.extend(plan_bidirectional_static_nat(ctx, obj, seen_vips, number))
            continue
        no_nat = translation is None and obj.dynamic_destination_translation is None
        reasons = unsupported_fields(obj, {"from_zones", "to_zones", "source", "destination", "service", "disabled", "source_translation", "nat_type"})
        if obj.nat_type not in {None, "ipv4"}:
            reasons.append("Only IPv4 NAT is supported.")
        settings, dependencies = {}, [prev_item.key for prev_rule, prev_item in active_snat
                                          if nat_rules_overlap(ctx, prev_rule, obj) != OverlapResult.DISJOINT]
        if ctx.options.profile.get("nat_mode") != "central":
            reasons.append("Restricted SNAT requires an explicitly confirmed central NAT target.")
        if obj.rulebase_position not in {None, "local"} or obj.disabled not in {"yes", "no"} or obj.service != "any":
            reasons.append("NAT needs local ordering, explicit state, and an unrestricted service match.")
        translation = obj.source_translation
        if obj.destination_translation is not None or obj.dynamic_destination_translation is not None:
            reasons.append("DNAT remains manual until exact-version commands and packet-flow equivalence are verified.")
        if no_nat:
            if {"source_translation", "destination_translation", "dynamic_destination_translation"} & set(obj.explicit_fields):
                reasons.append("Explicit but unresolved translation must not be interpreted as no-NAT.")
            if ctx.options.profile.get("traffic_baseline") != "empty" or obj.disabled != "no":
                reasons.append("No-NAT requires an explicit active rule and empty target traffic baseline.")
            # FortiOS separates VIP and central-SNAT lookups. A no-NAT rule cannot
            # exempt a VIP or reverse static mapping in the same way as PAN-OS.
            for other in rules:
                if other is obj or other.disabled == "yes":
                    continue
                bidirectional = getattr(other.source_translation, "bi_directional", None) == "yes"
                if bidirectional or ((other.destination_translation is not None or other.dynamic_destination_translation is not None)
                        and nat_rules_overlap(ctx, obj, other) != OverlapResult.DISJOINT):
                    reasons.append("No-NAT overlaps a destination or bidirectional translation; joint lookup equivalence requires manual review.")
                    break
        elif translation is None or translation.translation_type != "dynamic-ip-and-port" or translation.raw_extra:
            reasons.append("Only explicit dynamic-ip-and-port source NAT or bounded no-NAT is supported.")
        else:
            if translation.translated_addresses is not None and translation.interface is not None:
                reasons.append("Mixed source translation modes are unsupported.")
            if getattr(translation, "translated_addresses", None):
                if ctx.options.profile.get("pool_return_routing") != "confirmed":
                    reasons.append("Confirm return routing for the translated pool; proxy ARP is deliberately disabled.")
                addresses = list(translation.translated_addresses)
                if len(addresses) == 1:
                    pool_range = _resolve_snat_pool_range(ctx, addresses[0])
                    if pool_range is None:
                        reasons.append("Pool references must resolve to an explicit IPv4 host, subnet, or range.")
                    else:
                        pool = ctx.item(obj, "ip_pool", "firewall ippool",
                                        {"type": "overload", "startip": pool_range[0], "endip": pool_range[1], "arp-reply": "disable"},
                                        reasons=reasons, target_name=ctx.name(obj)[:50] + "_pool")
                        result.append(pool)
                        settings["nat-ippool"] = pool.target_name
                        dependencies.append(pool.key)
                else:
                    pool_names = []
                    from ..models import FGPlannedItem
                    for p_idx, addr_spec in enumerate(addresses):
                        pool_range = _resolve_snat_pool_range(ctx, addr_spec)
                        if pool_range is None:
                            reasons.append("Pool references must resolve to an explicit IPv4 host, subnet, or range.")
                        else:
                            p_key = identity(obj, "ip_pool") + f":p{p_idx}"
                            p_name = ctx.name(obj)[:46] + f"_p{p_idx}"
                            pool = FGPlannedItem(
                                p_key, "ip_pool", ctx.item(obj, "ip_pool", "firewall ippool").source_scope,
                                obj.name or "unnamed", obj.source_path, p_name, ctx.options.vdom, "firewall ippool",
                                (("type", ("overload",)), ("startip", (pool_range[0],)), ("endip", (pool_range[1],)), ("arp-reply", ("disable",))),
                                (), tuple(dict.fromkeys(reasons)),
                            )
                            result.append(pool)
                            pool_names.append(pool.target_name)
                            dependencies.append(pool.key)
                    if pool_names:
                        settings["nat-ippool"] = tuple(pool_names)
            elif getattr(translation, "interface", None):
                target = ctx.options.interfaces.get(translation.interface)
                source_interfaces = [i for i in (*ctx.source.network.interfaces, *ctx.source.network.interface_units)
                                     if i.name == translation.interface and i.scope and i.scope.device_name == ctx.scope.device_name]
                try:
                    if (not target or len(source_interfaces) != 1 or len(source_interfaces[0].ipv4_addresses or ()) != 1
                            or IPv4Address(translation.ip) != IPv4Interface(source_interfaces[0].ipv4_addresses[0]).ip):
                        raise ValueError
                except (ValueError, TypeError):
                    reasons.append("Interface SNAT needs an explicit translated IP equal to the mapped interface's sole IPv4 address.")
                if obj.to_zones is None or len(obj.to_zones) != 1:
                    reasons.append("Interface SNAT requires one explicit outgoing zone.")
                zones = [z for z in ctx.source.network.zones if in_scope(z, ctx.scope) and z.name in (obj.to_zones or ())]
                if len(zones) != 1 or zones[0].members != [translation.interface]:
                    reasons.append("SNAT interface must be the only member of the outgoing zone.")
            else:
                reasons.append("Explicit translated address or interface is required.")
        for field, output, families in (("source", "orig-addr", ("address", "address_group")), ("destination", "dst-addr", ("address", "address_group"))):
            values, deps, errors = ctx.resolve(obj, field, getattr(obj, field), families)
            settings[output] = values
            dependencies.extend(deps)
            reasons.extend(errors)
        for field, output in (("from_zones", "srcintf"), ("to_zones", "dstintf")):
            _, deps, errors = ctx.resolve(obj, field, getattr(obj, field), ("zone",))
            members = [member for zone in ctx.source.network.zones if in_scope(zone, ctx.scope) and zone.name in (getattr(obj, field) or ()) for member in zone.members or ()]
            settings[output] = tuple(dict.fromkeys(ctx.options.interfaces.get(member, "") for member in members))
            if not members or any(member not in ctx.options.interfaces for member in members):
                reasons.append("Every NAT zone member requires an explicit physical/logical interface mapping.")
            dependencies.extend(deps)
            reasons.extend(errors)
        settings.update({"nat": "disable" if no_nat else "enable", "status": "disable" if obj.disabled == "yes" else "enable"})
        item = ctx.item(obj, "nat", "firewall central-snat-map", settings, dependencies, reasons, target_name=str(number))
        result.append(item)
        active_snat.append((obj, item))
    # A prior no-NAT exemption cannot be dropped while a potentially overlapping
    # independent VIP remains active. Preserve the blocked dependency on the VIP.
    no_nat_rules = [(rule, item) for rule, item in active_snat
                    if rule.source_translation is None and rule.dynamic_destination_translation is None]
    by_key = {identity(rule, "nat"): rule for rule in rules if rule.disabled != "yes"}
    updated = []
    for item in result:
        rule = by_key.get(item.key)
        if item.section == "firewall vip" and rule is None and item.key.endswith(":vip"):
            rule = by_key.get(item.key[:-4])
        if rule is not None and (rule.destination_translation is not None or getattr(rule.source_translation, "bi_directional", None) == "yes"):
            dependencies = [exemption.key for exemption_rule, exemption in no_nat_rules
                            if getattr(rule.source_translation, "bi_directional", None) == "yes"
                            or nat_rules_overlap(ctx, exemption_rule, rule) != OverlapResult.DISJOINT]
            if dependencies:
                item = replace(item, dependencies=tuple(dict.fromkeys((*item.dependencies, *dependencies))),
                               reasons=tuple(dict.fromkeys((*item.reasons, "No-NAT and VIP/static NAT precedence requires joint manual review."))))
        updated.append(item)
    return _block_overlapping_vips(updated)


def _mapped_host_in_egress_zone(ctx, policy_rule, dnat_rule, mapped_ip: str) -> bool:
    egress_zones = [z for z in ctx.source.network.zones if in_scope(z, ctx.scope) and z.name in (policy_rule.to_zones or ())]
    egress_interfaces = [i for i in (*ctx.source.network.interfaces, *ctx.source.network.interface_units)
                         if i.scope and i.scope.device_name == ctx.scope.device_name and any(i.name in (z.members or ()) for z in egress_zones)]
    try:
        return (len(egress_zones) == 1 and len(egress_interfaces) == 1 and len(egress_interfaces[0].ipv4_addresses or ()) == 1
                and IPv4Address(mapped_ip) in IPv4Interface(egress_interfaces[0].ipv4_addresses[0]).network
                and policy_rule.to_zones != dnat_rule.from_zones)
    except (ValueError, TypeError):
        return False


def _same_single_host(ctx, left, right):
    """Accept aliases only if both resolve to the same explicit IPv4 host."""
    a, b = resolve_address_set(ctx, left), resolve_address_set(ctx, right)
    if a is None or b is None:
        return False
    return (len(set(a)) == len(set(b)) == 1 and a[0].prefixlen == b[0].prefixlen == 32
            and a[0] == b[0])


def _translated_service_ports(vip_settings):
    """Single-port subset: preserve both sides of a verified TCP/UDP VIP."""
    if vip_settings.get("portforward") != ("enable",):
        return None
    protocol = vip_settings.get("protocol", ())
    external = vip_settings.get("extport", ())
    mapped = vip_settings.get("mappedport", ())
    if (protocol not in {("tcp",), ("udp",)} or len(external) != 1 or len(mapped) != 1
            or not all(re.fullmatch(r"[0-9]{1,5}", port) and 1 <= int(port) <= 65535
                       for port in (*external, *mapped))):
        return None
    return protocol[0], tuple(str(port) for port in sorted({int(external[0]), int(mapped[0])}))


def _plan_translated_service(ctx, rule, policy, vip, active_rules, nat_by_key):
    """Build a dedicated service only when the VIP gates the entire original port domain.

    A service union alone would widen access. The caller must restrict policy to
    the unique translated host and match-vip-only, with exact original service
    identity and verified distinct ingress/egress. Other NAT kinds are deferred
    because the target independently evaluates central SNAT after DNAT.
    """
    settings = dict(vip.settings)
    ports = _translated_service_ports(settings)
    if ports is None or vip.reasons:
        return None, "Translated destination port policy matching requires a verified single TCP/UDP port pair."
    if any(other is not rule and (
            other.destination_translation is None or other.source_translation is not None
            or other.dynamic_destination_translation is not None
            or other.disabled != "no"
            or nat_rules_overlap(ctx, rule, other) != OverlapResult.DISJOINT)
            for other in active_rules):
        return None, "Translated destination port policy matching requires disjoint destination-only NAT rules."
    for other in active_rules:
        if other is rule:
            continue
        other_vip = nat_by_key.get(identity(other, "nat"))
        if (other_vip is None or other_vip.section != "firewall vip" or other_vip.reasons
                or not dict(other_vip.settings).get("mappedip")
                or dict(other_vip.settings).get("mappedip") == settings.get("mappedip")):
            return None, "Translated destination port policy matching requires verified unique VIP mapped hosts."
    if any(other.source_order is None for other in active_rules) or len({other.source_order for other in active_rules}) != len(active_rules):
        return None, "Translated destination port policy matching requires known unique NAT order."
    if rule.service in ctx.predefined_ports or any(
            obj.name == rule.service and in_scope(obj, ctx.scope) for obj in ctx.source.objects.service_groups):
        return None, "Translated destination port policy matching has an ambiguous service reference."
    _, service_deps, errors = ctx.resolve(rule, "service", [rule.service], ("service", "service_group"))
    _, policy_deps, policy_errors = ctx.resolve(policy, "service", policy.service, ("service", "service_group"))
    if errors or policy_errors or len(service_deps) != 1 or service_deps != policy_deps:
        return None, "Translated destination port policy matching requires the same resolved native service for NAT and security policy."
    protocol, values = ports
    name = "dnat_svc_" + digest((vip.key, protocol, values))[:16]
    if name in ctx.names.values() or name in ctx.predefined_ports:
        return None, "Generated translated service name conflicts with an existing source object."
    item = ctx.item(rule, "dnat_service", "firewall service custom",
                    {"protocol": "TCP/UDP/SCTP", protocol + "-portrange": values},
                    service_deps, target_name=name)
    # Expose as an ordinary service for category review, while retaining a
    # separate generated identity and original NAT source attribution.
    item = replace(item, family="service")
    ctx.dnat_services[item.key] = item
    return item, None


def _may_match_mapped_host(ctx, policy, nat_rule, mapped):
    if zones_overlap(policy.from_zones, nat_rule.from_zones) == OverlapResult.DISJOINT:
        return False
    if not mapped or policy.negate_destination != "no":
        return True
    try:
        host = IPv4Network(mapped + "/32")
    except (TypeError, ValueError):
        return True
    return address_sets_overlap(resolve_address_set(ctx, policy.destination),
                                (host,)) != OverlapResult.DISJOINT


def link_nat_and_policies(ctx, nat_items, policies):
    """Attach overlap-scoped NAT dependencies and rewrite exclusively matched DNAT policies."""
    nat_rules = {identity(r, "nat"): r for r in ctx.source.nat.rules if in_scope(r, ctx.scope) and r.disabled != "yes"}
    pol_rules = {identity(r, "policy"): r for r in ctx.source.firewall.security_rules if in_scope(r, ctx.scope)}
    nat_by_key = {item.key: item for item in nat_items if item.family == "nat"}
    dnat_host_by_nat_key = {}
    for item in nat_items:
        if item.family == "dnat_address":
            nat_key = "nat:" + item.key.split(":", 1)[1]
            dnat_host_by_nat_key[nat_key] = item

    active_rules = tuple(nat_rules.values())
    updated = []
    for pol_item in policies:
        pol_rule = pol_rules.get(pol_item.key)
        if pol_rule is None:
            updated.append(pol_item)
            continue
        deps = list(pol_item.dependencies)
        reasons = list(pol_item.reasons)
        settings = dict(pol_item.settings)
        affecting_dnats = []
        for nat_key, nat_rule in nat_rules.items():
            nat_item = nat_by_key.get(nat_key)
            # An original-address direct rule may acquire an unintended match
            # after Central DNAT rewrites the destination. This is independent
            # of whether the original PAN-OS NAT and policy domains overlap.
            if nat_item is not None and nat_item.section == "firewall vip" and nat_rule.destination_translation is not None:
                mapped = dict(nat_item.settings).get("mappedip", ("",))[0]
                if pol_rule.disabled != "yes" and _may_match_mapped_host(ctx, pol_rule, nat_rule, mapped):
                    if not _same_single_host(ctx, pol_rule.destination, nat_rule.destination):
                        reasons.append("Policy may match a translated VIP host in FortiOS that it did not match in PAN-OS; direct/DNAT separation is required.")
            if nat_affects_policy(ctx, nat_rule, pol_rule) == OverlapResult.DISJOINT:
                continue
            if nat_item is not None:
                deps.append(nat_item.key)
            else:
                reasons.append("Potentially applicable source NAT has no planned target item.")
            if nat_rule.destination_translation is not None:
                dnat_host = dnat_host_by_nat_key.get(nat_key)
                if dnat_host is not None:
                    deps.append(dnat_host.key)
                affecting_dnats.append((nat_rule, nat_item, dnat_host))
        if len(affecting_dnats) == 1:
            dnat_rule, vip_item, dnat_host = affecting_dnats[0]
            exclusive = (
                dnat_host is not None
                and _same_single_host(ctx, pol_rule.destination, dnat_rule.destination)
                and pol_rule.from_zones == dnat_rule.from_zones
                and pol_rule.negate_destination == "no"
                and pol_rule.negate_source == "no"
                and pol_rule.action == "allow"
                and (dnat_rule.service in {None, "any"} or pol_rule.service == [dnat_rule.service])
            )
            if exclusive:
                mapped_ip = dict(vip_item.settings).get("mappedip", ("",))[0] if vip_item else ""
                if not mapped_ip or not _mapped_host_in_egress_zone(ctx, pol_rule, dnat_rule, mapped_ip):
                    reasons.append("Mapped host must have one verified connected post-NAT zone, separate from ingress.")
                # Another VIP into the same mapped host could also match match-vip-only.
                # Do not treat that target predicate as unique without explicit proof.
                if vip_item is None or any(
                        other.key != vip_item.key and other.section == "firewall vip"
                        and dict(other.settings).get("mappedip") == (mapped_ip,)
                        for other in nat_items):
                    reasons.append("Multiple VIPs share the mapped host; exclusive post-NAT matching is unverified.")
                if vip_item and dict(vip_item.settings).get("portforward") == ("enable",) and dict(vip_item.settings).get("extport") != dict(vip_item.settings).get("mappedport"):
                    if not reasons and pol_rule.service == [dnat_rule.service]:
                        service, error = _plan_translated_service(ctx, dnat_rule, pol_rule, vip_item, active_rules, nat_by_key)
                        if error:
                            reasons.append(error)
                        else:
                            settings["service"] = (service.target_name,)
                            deps.append(service.key)
                    else:
                        reasons.append("Translated destination port policy matching requires an exclusive, otherwise supported policy.")
                settings["dstaddr"] = (dnat_host.target_name,)
                settings["match-vip-only"] = ("enable",)
            else:
                reasons.append("Policy overlaps destination NAT without exclusive VIP match; split direct and DNAT rules.")
        elif len(affecting_dnats) > 1:
            reasons.append("Policy overlaps multiple destination NAT rules; split direct and DNAT rules.")
        updated.append(replace(pol_item, settings=tuple(settings.items()),
                               dependencies=tuple(dict.fromkeys(deps)), reasons=tuple(dict.fromkeys(reasons))))
    return updated
