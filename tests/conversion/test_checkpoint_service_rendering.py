from importlib import import_module
from types import SimpleNamespace
import pytest

@pytest.mark.parametrize("pair", ["checkpoint_to_fortigate", "checkpoint_to_palo_alto"])
def test_native_service_lists_and_group_cycle(pair):
    services = import_module(f"fwmigrate.conversion.{pair}.planning.services")
    naming = import_module(f"fwmigrate.conversion.{pair}.planning.naming")
    row = SimpleNamespace(name="ports", uid="s1", object_type="service-tcp", port="80,443,8080-8082")
    group = SimpleNamespace(name="cycle", uid="g1", members=["g1"])
    scoped = SimpleNamespace(scope_label="default", services=[row], service_groups=[group])
    result = services.plan_services(scoped, naming.DeterministicNamingRegistry(), "root" if pair.endswith("fortigate") else "vsys1")
    assert len(result.items) == 2
    item = result.by_uid["s1"]
    assert not item.blockers
    settings = dict(item.settings)
    if pair.endswith("fortigate"):
        assert settings["tcp-portrange"] == ("80","443","8080-8082")
    else:
        assert settings["port"] == "80,443,8080-8082"
        row.source_port = "1024-65535"
        result = services.plan_services(scoped, naming.DeterministicNamingRegistry(), "vsys1")
        item = result.by_uid["s1"]
        assert dict(item.settings)["source-port"] == "1024-65535"
        assert ("service",item.target_name,"protocol","tcp","source-port","1024-65535") in item.set_paths
    assert result.by_uid["g1"].blockers
    assert not result.by_uid["g1"].dependencies
