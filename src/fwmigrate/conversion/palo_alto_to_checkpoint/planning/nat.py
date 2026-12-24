"""Bounded ordered fixed-host Hide NAT in a new Check Point Management package."""
from dataclasses import replace
from ipaddress import IPv4Address, IPv4Network
from .objects import item, operation, binding
from .package import package_keys
from .source_scope import in_scope


def _object(names, objects):
    if not names or len(names) != 1 or names == ["any"]:
        raise ValueError("NAT_REQUIRES_ONE_EXPLICIT_ADDRESS_OBJECT")
    rows = [row for row in objects if row.family in {"address", "address_group"} and row.source_name == names[0]]
    if len(rows) != 1 or rows[0].family != "address" or rows[0].blockers:
        raise ValueError("NAT_ADDRESS_OBJECT_UNRESOLVED_OR_AMBIGUOUS")
    row = rows[0]
    body = dict(row.settings)["management_operation"]
    if body["path"] not in {"/web_api/add-host", "/web_api/add-network"}:
        raise ValueError("NAT_REQUIRES_IPV4_HOST_OR_PREFIX")
    return row, body["request_body_template"]


def plan_nat(source, selected, options, objects, context):
    rules = sorted((row for row in source.nat_rules if in_scope(row, selected)),
                   key=lambda row: row.source_order if row.source_order is not None else 10**9)
    active = [row for row in rules if row.disabled != "yes"]
    order_known = all(row.source_order is not None for row in active) and len({row.source_order for row in active}) == len(active)
    result, previous = [], None
    for order, rule in enumerate(rules):
        if rule.disabled == "yes":
            result.append(item(rule, "inactive_nat", blockers=("SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED",), order=order))
            continue
        blockers, deps, settings = list(context), [], ()
        row = item(rule, "nat", order=order)
        try:
            if (options.target_mode != "new" or not order_known or not options.policy_package
                    or not options.management_target or not options.management_domain
                    or len(options.install_on) != 1 or options.install_on[0].casefold() in {"any", "policy targets"}):
                raise ValueError("NAT_REQUIRES_NEW_PACKAGE_KNOWN_ORDER_AND_EXPLICIT_GATEWAY")
            if (rule.disabled != "no" or rule.rulebase_position not in {None, "local"}
                    or rule.nat_type not in {None, "ipv4"} or rule.raw_extra
                    or rule.from_zones != ["any"] or rule.to_zones != ["any"] or rule.service != "any"
                    or rule.to_interface or rule.active_active_device_binding
                    or rule.destination_translation is not None or rule.dynamic_destination_translation is not None
                    or set(rule.explicit_fields) - {"name", "from_zones", "to_zones", "source", "destination",
                        "service", "disabled", "source_translation", "nat_type", "description", "tags", "group_tag"}):
                raise ValueError("NAT_ZONE_SERVICE_OR_TRANSLATION_SEMANTICS_UNSUPPORTED")
            tr = rule.source_translation
            if (tr is None or tr.translation_type != "dynamic-ip-and-port" or tr.raw_extra
                    or getattr(tr, "interface", None) or getattr(tr, "ip", None)
                    or len(getattr(tr, "translated_addresses", ()) or ()) != 1):
                raise ValueError("NAT_ONLY_SINGLE_FIXED_HOST_HIDE_SUPPORTED")
            src, source_body = _object(rule.source, objects)
            translated, target_body = _object(tr.translated_addresses, objects)
            if "ipv4-address" not in target_body:
                raise ValueError("NAT_HIDE_ADDRESS_MUST_BE_ONE_IPV4_HOST")
            target_ip = IPv4Address(target_body["ipv4-address"])
            source_prefix = (IPv4Network(source_body["ipv4-address"] + "/32") if "ipv4-address" in source_body
                             else IPv4Network(f"{source_body['subnet4']}/{source_body['mask-length4']}"))
            if target_ip in source_prefix or src.key == translated.key:
                raise ValueError("NAT_HIDE_ADDRESS_MUST_DIFFER_FROM_SOURCE")
            if rule.destination == ["any"] and not any(obj.source_name == "any" and obj.family in {"address", "address_group"} for obj in objects):
                destination = "Any"
            else:
                dst, _ = _object(rule.destination, objects)
                destination = binding(dst.key)
                deps.append(dst.key)
            deps.extend((*package_keys(options.source_scope), src.key, translated.key))
            if previous:
                deps.append(previous)
            position = {"below": binding(previous)} if previous else 1
            body = {"package": options.policy_package, "name": row.target_name, "position": position, "enabled": True,
                    "original-source": binding(src.key), "original-destination": destination,
                    "original-service": "Any", "translated-source": binding(translated.key),
                    "translated-destination": "Original", "translated-service": "Original",
                    "method": "hide", "install-on": list(options.install_on),
                    "comments": "Migrated PAN-OS source NAT; verify gateway and return routing before installation."}
            settings = (operation(row.key, "add-nat-rule", body, "rule_uid"),)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            blockers.append(str(exc) or "ACTIVE_OR_UNKNOWN_NAT_UNSUPPORTED")
        result.append(item(rule, "nat", settings=settings, dependencies=deps, blockers=blockers, order=order))
        previous = row.key
    if any(row.family == "nat" and row.blockers for row in result):
        result = [replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "ACTIVE_OR_UNKNOWN_NAT_BLOCKS_ORDERED_EXPORT"))))
                  if row.family == "nat" else row for row in result]
    return result
