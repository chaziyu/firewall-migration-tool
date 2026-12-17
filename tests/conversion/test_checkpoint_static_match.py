from types import SimpleNamespace as N
from fwmigrate.conversion.checkpoint_static_match import normalize_ports, resolve_index, special_any, ambiguous_names


def test_exact_port_union_and_invalid_selectors():
    assert normalize_ports("443,80,82-84,81,8443") == "80-84,443,8443"
    for invalid in ("", "80,", "0", "65536", "443-80", ">1023", "any", True):
        assert normalize_ports(invalid) is None


def test_uid_and_ambiguous_name_resolution():
    a, b = N(name="Same"), N(name="same")
    index = N(by_uid={"a": a, "b": b}, by_name={}, ambiguous_names=ambiguous_names([a,b]))
    assert resolve_index(index, "a", "Same") is a
    assert resolve_index(index, "unknown", "Same") is None
    assert resolve_index(index, None, "Same") is None
    assert resolve_index(index, None, "a") is a
    assert special_any(index, None, "Any")
    assert not special_any(index, "unknown", "Any")
    index.by_name["any"] = a
    assert not special_any(index, None, "Any")


def test_native_panos_rule_hierarchy():
    from fwmigrate.conversion.checkpoint_to_palo_alto.rendering.panos import _format_path
    assert _format_path(("security-rule","test","action","drop"),target_vsys="vsys1",section="security-rule") == "set vsys vsys1 rulebase security rules test action drop"
    assert _format_path(("nat-rule","test","service","any"),target_vsys="vsys1",section="nat-rule") == "set vsys vsys1 rulebase nat rules test service any"
