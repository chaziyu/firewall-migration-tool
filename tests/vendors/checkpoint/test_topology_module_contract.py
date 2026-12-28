"""Keep Check Point semantic topology and report projection independent."""


def test_checkpoint_topology_contract():
    from fwmigrate.vendors.checkpoint.relationships.interface_topology import (
        CPInterfaceTopology, build_interface_topology,
    )
    from fwmigrate.vendors.checkpoint.relationships.interface_topology_projection import (
        build_checkpoint_topology_rows,
    )
    from fwmigrate.vendors.checkpoint.model.source import CheckPointConfig

    assert isinstance(build_interface_topology(CheckPointConfig()), CPInterfaceTopology)
    rows = build_checkpoint_topology_rows([
        {"name": "bond0", "device_uid": "gateway-a", "aggregate_members": ["eth1"]},
        {"name": "eth1", "device_uid": "gateway-a"},
        {"name": "eth1", "device_uid": "gateway-b"},
    ])
    assert rows[1]["topology_parent_id"] == rows[0]["topology_id"]
    assert rows[1]["topology_depth"] == 1
    assert rows[2]["topology_parent_id"] is None
