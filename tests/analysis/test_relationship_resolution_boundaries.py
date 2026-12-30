"""Selected-record resolution must not treat unknown scope as root."""
from fwmigrate.source_reporting.policy_relationships import _fg_resolve
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind, build_reference_index


def test_empty_scope_does_not_inherit_root_interface():
    from types import SimpleNamespace
    config = FortiGateConfig(network={"interfaces": [FGInterface(name="wan1", vdom="root")]})
    index = build_reference_index(config)
    kinds = (ReferenceKind.INTERFACE,)
    assert _fg_resolve(index, SimpleNamespace(vdom="root"), "wan1", kinds)[0] == "resolved"
    assert _fg_resolve(index, SimpleNamespace(vdom=""), "wan1", kinds)[1] is None
    assert _fg_resolve(index, SimpleNamespace(vdom=None), "wan1", kinds)[0] == "unverified"
