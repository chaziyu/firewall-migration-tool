from types import SimpleNamespace
from fwmigrate.conversion.fortigate_to_checkpoint.planning.objects import plan_native_groups
from fwmigrate.conversion.fortigate_to_checkpoint.planning.naming import item_key
from fwmigrate.vendors.fortigate.model.address import FGAddress, FGAddressGroup
from fwmigrate.vendors.fortigate.relationships.references import ReferenceIndex, ReferenceKind

def test_native_address_group_uses_verified_member_bindings_and_blocks_cycles():
    address = FGAddress(name="host", type="ipmask", subnet="10.0.0.1 255.255.255.255")
    group = FGAddressGroup(name="servers", members=["host"])
    cycle = FGAddressGroup(name="cycle", members=["cycle"])
    index = ReferenceIndex()
    index.add(ReferenceKind.ADDRESS, vdom="root", name="host", target=address)
    for obj in (group, cycle):
        index.add(ReferenceKind.ADDRESS_GROUP, vdom="root", name=obj.name, target=obj)
    source = SimpleNamespace(address_groups=[group, cycle], service_groups=[])
    derived = SimpleNamespace(references=index)
    key = item_key("root", "address", "host")
    rows, refs = plan_native_groups(source, derived, "root", [], [SimpleNamespace(key=key)], [], {}, {})
    good, bad = rows
    assert good.dependencies == (key,)
    assert dict(good.settings)["management_operation"]["path"] == "/web_api/add-group"
    assert dict(good.settings)["management_operation"]["request_body_template"]["members"] == [{"$response_binding": key + ".uid"}]
    assert bad.blockers
    assert refs[("address_group", "servers")][1] == good.key


def test_native_service_group_uses_verified_member_binding():
    from fwmigrate.vendors.fortigate.model.service import FGService, FGServiceGroup
    service = FGService(name="web", tcp_portrange="443")
    group = FGServiceGroup(name="apps", members=["web"])
    index = ReferenceIndex()
    index.add(ReferenceKind.SERVICE, vdom="root", name="web", target=service)
    index.add(ReferenceKind.SERVICE_GROUP, vdom="root", name="apps", target=group)
    source = SimpleNamespace(address_groups=[], service_groups=[group])
    derived = SimpleNamespace(references=index, services=SimpleNamespace(groups=[]))
    key = item_key("root", "service_leaf", "web")
    leaves = {"web": [("web-target", key)]}
    rows, _ = plan_native_groups(source, derived, "root", [], [], [SimpleNamespace(key=key)], leaves, leaves)
    assert rows[0].dependencies == (key,)
    assert dict(rows[0].settings)["management_operation"]["path"] == "/web_api/add-service-group"
