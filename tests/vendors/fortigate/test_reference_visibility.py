from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.relationships.references import build_reference_index, ReferenceKind
from fwmigrate.vendors.fortigate.relationships.references.scope import reference_scope_for
from fwmigrate.vendors.fortigate.model.common.scope import FGSourceScope
from tests.vendors.fortigate.test_scope_propagation import SOURCE


def test_visibility_uses_owner_and_never_global_as_vdom():
    config = extract_fortigate_config(parse_fortigate_config(SOURCE)).config
    index = build_reference_index(config)
    assert index.get(ReferenceKind.INTERFACE, vdom="red", name="port1") is config.network.interfaces[0]
    assert index.get(ReferenceKind.INTERFACE, vdom="root", name="port1") is None
    assert index.get(ReferenceKind.INTERFACE, vdom="root", name="unassigned") is None
    assert index.get(ReferenceKind.ADDRESS, vdom="global", name="shared-name") is None
    status, target = index.lookup(ReferenceKind.ADDRESS, scope=FGSourceScope(kind="global"), name="shared-name")
    assert status == "Resolved" and target is config.objects.addresses[0]
    assert index.get(ReferenceKind.ADDRESS, vdom="red", name="shared-name") is config.objects.addresses[2]
    assert reference_scope_for(config.network.interfaces[1], interface=True).kind == "unknown"


def test_duplicate_and_unknown_scope_are_unresolved():
    index = build_reference_index(extract_fortigate_config(parse_fortigate_config(SOURCE)).config)
    index.add(ReferenceKind.ADDRESS, vdom="red", name="shared-name", target=object())
    assert index.lookup(ReferenceKind.ADDRESS, scope=FGSourceScope(kind="vdom", vdom="red"),
                        name="shared-name") == ("Ambiguous", None)
    assert index.lookup(ReferenceKind.ADDRESS, scope=FGSourceScope(kind="unknown"),
                        name="shared-name") == ("Scope unverified", None)


def test_unknown_scope_cannot_become_root_in_conversion_or_route_lookup():
    from fwmigrate.analysis.traffic.route_lookup import lookup_fortigate_route
    from fwmigrate.conversion.fortigate_to_palo_alto.planner import FortiGateToPaloAltoPlanner
    from fwmigrate.vendors.fortigate.model.objects.address import FGAddress
    from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
    from fwmigrate.vendors.fortigate.model.common.scope import FGSourceScope
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig

    unknown = FGSourceScope(kind="unknown")
    config = FortiGateConfig(
        objects={"addresses": [FGAddress(name="hidden", vdom="root", source_scope=unknown)]},
        network={
            "interfaces": [FGInterface(name="port1", vdom="root", ip="192.0.2.1 255.255.255.0", source_scope=unknown)],
        },
    )
    route = lookup_fortigate_route(config, "192.0.2.10", vdom="root")
    assert not route["candidates"]
    plan = FortiGateToPaloAltoPlanner().plan(config, None)
    assert not plan.addresses and not plan.interfaces
    assert len(plan.issues) == 2
    assert all(issue.code == "source_scope_unverified" for issue in plan.issues)


def test_duplicate_reference_is_reported_as_ambiguous():
    from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    from fwmigrate.vendors.fortigate.relationships.references import collect_broken_references
    from fwmigrate.vendors.fortigate.validation.rules.references import _broken_reference_issue

    config = extract_fortigate_config(parse_fortigate_config(SOURCE)).config
    index = build_reference_index(config)
    index.add(ReferenceKind.ADDRESS, vdom="red", name="shared-name", target=object())
    config = FortiGateConfig(firewall={"firewall_policies": [FGFirewallPolicy(policy_id=1, vdom="red", srcaddr=["shared-name"])]})
    broken = collect_broken_references(config, index=index)
    assert any(item.resolution_status == "Ambiguous" for item in broken)
    assert any("Ambiguous" in _broken_reference_issue(item).issue.message for item in broken)
