from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.objects.service import FGService, FGServiceGroup
from fwmigrate.vendors.fortigate.transform.services import transform_services


def test_multiple_protocols_and_source_port_constraints_are_exact():
    result = transform_services(FortiGateConfig(objects={"services": [
        FGService(name="multi", tcp_portrange="80 443:1024-65535", udp_portrange="53", sctp_portrange="5000-5002"),
    ]}))
    assert [(item.protocol, item.port, item.source_port) for item in result.services] == [
        ("tcp", "80", None), ("tcp", "443", "1024-65535"),
        ("udp", "53", None), ("sctp", "5000-5002", None),
    ]


def test_malformed_port_ranges_are_reviewed_and_never_normalized():
    config = FortiGateConfig(objects={"services": [
        FGService(name="bad", protocol="TCP", tcp_portrange="443 9000-8000 70000 80:bad"),
    ]})
    result = transform_services(config)
    assert [(item.protocol, item.port, item.source_port) for item in result.services] == [("tcp", "443", None)]
    assert len(result.issues) == 3
    assert all("Malformed TCP port token" in issue.message for issue in result.issues)
    assert config.objects.services[0].tcp_portrange == "443 9000-8000 70000 80:bad"
    only_bad = transform_services(FortiGateConfig(objects={"services": [
        FGService(name="only-bad", protocol="TCP", tcp_portrange="9000-8000"),
    ]}))
    assert [(item.protocol, item.port) for item in only_bad.services] == [("tcp", None)]


def test_generated_names_avoid_service_and_group_collisions_deterministically():
    result = transform_services(FortiGateConfig(objects={
        "services": [FGService(name="web", tcp_portrange="80 443")],
        "service_groups": [FGServiceGroup(name="web-1", members=["web"])],
    }))
    assert [item.name for item in result.services] == ["web-1-2", "web-2"]
    assert result.groups[0].members == ("web-1-2", "web-2")


def test_configured_group_cycle_is_preserved_without_eager_flattening():
    result = transform_services(FortiGateConfig(objects={"service_groups": [
        FGServiceGroup(name="a", members=["b"]),
        FGServiceGroup(name="b", members=["a"]),
    ]}))
    assert [(group.name, group.members) for group in result.groups] == [("a", ("b",)), ("b", ("a",))]
