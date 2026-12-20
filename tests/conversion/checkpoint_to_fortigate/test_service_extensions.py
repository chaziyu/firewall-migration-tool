from types import SimpleNamespace as N

from fwmigrate.conversion.checkpoint_to_fortigate.planning.services import plan_services
from fwmigrate.conversion.checkpoint_to_fortigate.planning.naming import DeterministicNamingRegistry


def test_explicit_source_port_and_icmp_type_code():
    tcp = N(name="restricted", uid="tcp", object_type="service-tcp", port="443,8443", source_port="1024-65535")
    icmp = N(name="echo", uid="echo", object_type="service-icmp", icmp_type=8, icmp_code=0)
    scope = N(scope_label="default", services=[tcp,icmp], service_groups=[])
    def plan():
        return plan_services(scope, DeterministicNamingRegistry(), "root").by_uid
    rows = plan()
    assert dict(rows["tcp"].settings)["tcp-portrange"] == ("443:1024-65535","8443:1024-65535")
    assert not rows["tcp"].blockers
    assert dict(rows["echo"].settings) == {"protocol":("ICMP",),"icmptype":("8",),"icmpcode":("0",)}
    assert not rows["echo"].blockers
    tcp.source_port = "1024,2048"
    icmp.icmp_code = None
    rows = plan()
    assert rows["tcp"].blockers and rows["echo"].blockers


def test_protocol_conflicts_are_blocked():
    tcp = N(name="conflicting", uid="tcp", object_type="service-tcp", protocol="udp", port="443")
    icmp = N(name="echo", uid="echo", command="show-services-icmp", icmp_type=8, icmp_code=0, ip_protocol=1)
    rows = plan_services(N(scope_label="default", services=[tcp,icmp], service_groups=[]),
                         DeterministicNamingRegistry(), "root").by_uid
    assert "SERVICE_PROTOCOL_CONFLICT" in rows["tcp"].blockers
    assert not rows["echo"].blockers
