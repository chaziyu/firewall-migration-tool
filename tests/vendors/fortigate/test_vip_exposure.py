from fwmigrate.vendors.fortigate.model.policy import FGPolicy
from fwmigrate.vendors.fortigate.model.source import FGConfig
from fwmigrate.vendors.fortigate.model.vip import FGVIP
from fwmigrate.vendors.fortigate.security_audit import find_fortigate_exposure


def test_vip_finding_and_target_use_only_external_port():
    name = "example_TCP7070"
    policy = FGPolicy(policy_id=7, action="accept", dstaddr=[name], srcaddr=["office"])

    def findings(external, mapped):
        vip = FGVIP(
            name=name, extip="8.8.8.8", portforward="enable", protocol="tcp",
            extport=external, mappedport=mapped, mappedip=["10.0.0.7"],
        )
        return find_fortigate_exposure(FGConfig(vips=[vip], policies=[policy]))

    for external in (None, "", "7070", "invalid"):
        assert findings(external, "8080") == []

    row, = findings("8080", "22")
    assert row["display_protocols"] == ["HTTP-Alt (8080) → 10.0.0.7"]
    assert row["severity"] == "warn"
    assert row["restricted"] is True
    assert row["targets"] == [{"ip": "8.8.8.8", "port": 8080, "protocol": "HTTP-Alt"}]
