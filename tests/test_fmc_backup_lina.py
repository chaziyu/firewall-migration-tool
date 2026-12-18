from fwmigrate.vendors.cisco_ftd.fmc.backup.lina import select_network_lines


def test_lina_projection_omits_unmodeled_and_secret_bearing_statements():
    text = (
        "hostname synthetic\n"
        "interface GigabitEthernet0/0\n"
        " nameif outside\n"
        " description not retained\n"
        " ip address 192.0.2.2 255.255.255.0\n"
        " no shutdown\n"
        "tunnel-group synthetic ipsec-attributes\n"
        " ikev1 pre-shared-key synthetic-secret\n"
        "route outside 0.0.0.0 0.0.0.0 192.0.2.1 1\n"
    )
    projected, omitted, offsets = select_network_lines(text)
    assert "synthetic-secret" not in projected
    assert "description" not in projected
    assert " ip address 192.0.2.2 255.255.255.0" in projected
    assert "route outside" in projected
    assert offsets == [2, 3, 5, 6, 9]
    assert omitted == 4


def test_lina_projection_ignores_invalid_route():
    projected, omitted, offsets = select_network_lines("route outside not-an-ip 0.0.0.0 192.0.2.1")
    assert not projected
    assert omitted == 1
    assert offsets == []
