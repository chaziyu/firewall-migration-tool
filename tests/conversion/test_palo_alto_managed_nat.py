from types import SimpleNamespace
import pytest
from fwmigrate.conversion.palo_alto_to_checkpoint.planning.nat import _object
from fwmigrate.conversion.palo_alto_to_cisco_ftd.planning.nat import _ref

def test_checkpoint_nat_address_is_exact_and_uid_bound():
    row = SimpleNamespace(source_name="host", family="address", blockers=(), key="a",
        settings=(("management_operation", {"path": "/web_api/add-host", "request_body_template": {"ipv4-address": "192.0.2.10"}}),))
    assert _object(["host"], [row])[1]["ipv4-address"] == "192.0.2.10"
    with pytest.raises(ValueError):
        _object(["host"], [row, row])
    with pytest.raises(ValueError):
        _object(["any"], [row])

def test_fmc_nat_reference_is_type_and_id_bound():
    row = SimpleNamespace(source_name="net", family="address", blockers=(), key="a",
                          settings=(("fmc_type", "Network"),))
    assert _ref(["net"], [row], "address")[1] == {"id": {"$response_binding": "a.id"}, "type": "Network"}
    with pytest.raises(ValueError):
        _ref(["net"], [row, row], "address")
    with pytest.raises(ValueError):
        _ref(["net"], [row], "zone")
