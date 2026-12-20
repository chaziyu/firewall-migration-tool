from fwmigrate.conversion.palo_alto_to_fortigate.planning.nat import _translated_service_ports


def test_single_port_translation_keeps_exact_protocol_and_two_ports():
    settings = {"portforward": ("enable",), "protocol": ("tcp",), "extport": ("8443",), "mappedport": ("443",)}
    assert _translated_service_ports(settings) == ("tcp", ("443", "8443"))
    assert _translated_service_ports({**settings, "protocol": ("udp",)}) == ("udp", ("443", "8443"))
    assert _translated_service_ports({**settings, "mappedport": ("8443",)}) == ("tcp", ("8443",))


def test_unsupported_port_shapes_do_not_expand_service():
    settings = {"portforward": ("enable",), "protocol": ("tcp",), "extport": ("8443",), "mappedport": ("443",)}
    for update in ({"mappedport": ("443-444",)}, {"extport": ("0",)}, {"extport": ("65536",)},
                   {"protocol": ("sctp",)}, {"portforward": ("disable",)}, {"mappedport": ()}):
        assert _translated_service_ports({**settings, **update}) is None
