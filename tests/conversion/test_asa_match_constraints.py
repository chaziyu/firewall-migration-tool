import pytest


@pytest.mark.parametrize("pair", ["cisco_asa_to_fortigate", "cisco_asa_to_palo_alto"])
def test_overlap_retains_source_ports_and_schedule_uncertainty(pair):
    from importlib import import_module
    module = import_module(f"fwmigrate.conversion.{pair}.semantics.traffic_match")
    left = module.TrafficMatch("scope", source_ports=(module.PortRange(1000, 2000),))
    right = module.TrafficMatch("scope", source_ports=(module.PortRange(3000, 4000),))
    assert left.overlaps(right) is module.TriState.FALSE
    left = module.TrafficMatch("scope", schedule="business")
    right = module.TrafficMatch("scope", schedule="weekend")
    assert left.overlaps(right) is module.TriState.UNKNOWN


def test_fortigate_subset_preserves_source_ports_and_schedule():
    from fwmigrate.conversion.cisco_asa_to_fortigate.semantics.traffic_match import TrafficMatch, PortRange, TriState
    broad = TrafficMatch("scope")
    restricted = TrafficMatch("scope", source_ports=(PortRange(1000, 2000),))
    assert broad.is_subset_of(restricted) is TriState.FALSE
    assert restricted.is_subset_of(broad) is TriState.TRUE
    assert broad.is_subset_of(TrafficMatch("scope", schedule="business")) is TriState.FALSE
    assert TrafficMatch("scope", schedule="weekend").is_subset_of(TrafficMatch("scope", schedule="business")) is TriState.UNKNOWN
