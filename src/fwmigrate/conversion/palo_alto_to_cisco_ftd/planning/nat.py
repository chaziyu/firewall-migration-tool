"""Bounded new FMC NAT policy with a single interface PAT rule."""
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Interface
from ..models import FTDPlanItem
from .objects import item, operation, binding
from .source_scope import in_scope


def _ref(names, objects, family):
    if not names or len(names) != 1 or names == ["any"]:
        raise ValueError("NAT_REQUIRES_ONE_EXPLICIT_OBJECT_OR_ZONE")
    families = {family, "address_group"} if family == "address" else {family}
    matches = [row for row in objects if row.source_name == names[0] and row.family in families]
    if len(matches) != 1 or matches[0].family != family or matches[0].blockers:
        raise ValueError("NAT_REFERENCE_UNRESOLVED_OR_AMBIGUOUS")
    row = matches[0]
    fmc_type = dict(row.settings).get("fmc_type")
    if fmc_type not in ({"Host", "Network"} if family == "address" else {"SecurityZone"}):
        raise ValueError("NAT_OBJECT_TYPE_UNSUPPORTED")
    return row, binding(row.key, fmc_type)


def plan_nat(source, selected, options, domain_id, objects, context):
    rules = [row for row in source.nat_rules if in_scope(row, selected)]
    active = [row for row in rules if row.disabled != "yes"]
    result = []
    policy_name = "PAN_NAT_" + sha256((options.source_scope + ":" + str(options.policy_name)).encode()).hexdigest()[:16]
    container_key = "nat_policy:" + policy_name
    for order, rule in enumerate(rules):
        if rule.disabled == "yes":
            result.append(item(rule, "inactive_nat", blockers=("SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED",), order=order))
            continue
        blockers, deps, settings = list(context), [], ()
        row = item(rule, "nat", order=order)
        try:
            if (options.target_mode != "new" or len(active) != 1 or not options.policy_name
                    or not options.target_device_name):
                raise ValueError("NAT_REQUIRES_NEW_POLICY_ONE_ACTIVE_RULE_AND_EXPLICIT_DEVICE")
            if (rule.disabled != "no" or rule.rulebase_position not in {None, "local"}
                    or rule.nat_type not in {None, "ipv4"} or rule.raw_extra or rule.service != "any"
                    or rule.to_interface or rule.active_active_device_binding
                    or rule.destination_translation is not None or rule.dynamic_destination_translation is not None
                    or set(rule.explicit_fields) - {"name", "from_zones", "to_zones", "source", "destination",
                        "service", "disabled", "source_translation", "nat_type", "description", "tags", "group_tag"}):
                raise ValueError("NAT_SOURCE_MATCH_OR_TRANSLATION_SEMANTICS_UNSUPPORTED")
            tr = rule.source_translation
            if (tr is None or tr.translation_type != "dynamic-ip-and-port" or tr.raw_extra
                    or not getattr(tr, "interface", None) or not getattr(tr, "ip", None)
                    or getattr(tr, "translated_addresses", None)):
                raise ValueError("NAT_ONLY_EXPLICIT_INTERFACE_PAT_SUPPORTED")
            frm, frm_ref = _ref(rule.from_zones, objects, "zone")
            to, to_ref = _ref(rule.to_zones, objects, "zone")
            if frm.key == to.key:
                raise ValueError("NAT_INTRAZONE_UNSUPPORTED")
            src_zones = [zone for zone in source.zones if in_scope(zone, selected) and zone.name == frm.source_name]
            dst_zones = [zone for zone in source.zones if in_scope(zone, selected) and zone.name == to.source_name]
            if (len(src_zones) != 1 or len(src_zones[0].members or ()) != 1
                    or len(dst_zones) != 1 or dst_zones[0].members != [tr.interface]
                    or src_zones[0].members == dst_zones[0].members):
                raise ValueError("NAT_REQUIRES_SINGLE_DISTINCT_INGRESS_AND_EGRESS_INTERFACE")
            links = [link for link in source.interfaces if link.name == tr.interface
                     and link.scope and (in_scope(link, selected) or
                         link.scope.kind == "device" and link.scope.device_name == selected.device_name)]
            if (len(links) != 1 or links[0].raw_extra or links[0].mode != "layer3"
                    or len(links[0].ipv4_addresses or ()) != 1
                    or IPv4Interface(links[0].ipv4_addresses[0]).ip != IPv4Address(tr.ip)):
                raise ValueError("NAT_TRANSLATED_INTERFACE_IP_NOT_PROVEN")
            src, src_ref = _ref(rule.source, objects, "address")
            deps.extend((container_key, frm.key, to.key, src.key))
            body = {"type": "FTDManualNatRule", "section": "BEFORE_AUTO", "natType": "DYNAMIC",
                    "enabled": True, "sourceInterface": frm_ref, "destinationInterface": to_ref,
                    "originalSource": src_ref, "interfaceInTranslatedSource": True}
            if rule.destination != ["any"] or any(obj.source_name == "any" and obj.family in {"address", "address_group"} for obj in objects):
                dst, dst_ref = _ref(rule.destination, objects, "address")
                body["originalDestination"] = dst_ref
                body["translatedDestination"] = dst_ref
                deps.append(dst.key)
            root = f"/api/fmc_config/v1/domain/{domain_id}/policy/ftdnatpolicies"
            container = FTDPlanItem(key=container_key, family="nat_policy", source_scope=options.source_scope,
                source_name=policy_name, target_name=policy_name,
                settings=(operation(container_key, root, {"name": policy_name, "type": "FTDNatPolicy"}, "FTDNatPolicy"),),
                source_path="policy/ftdnatpolicies", source_kind="FTDNatPolicy", blockers=tuple(context))
            result.append(container)
            path = root + "/{$response_binding: " + container_key + ".id}/manualnatrules"
            settings = (operation(row.key, path, body, "FTDManualNatRule"),
                        ("target_interface_address_to_verify", tr.ip),
                        ("target_device_to_verify", options.target_device_name))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            blockers.append(str(exc) or "ACTIVE_OR_UNKNOWN_NAT_UNSUPPORTED")
        result.append(item(rule, "nat", settings=settings, dependencies=deps, blockers=blockers, order=order))
    return result
