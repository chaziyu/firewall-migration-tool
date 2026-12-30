from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.nat.vip import FGVIP
from fwmigrate.vendors.fortigate.security_audit import find_fortigate_exposure, find_fortigate_inbound_nat_risks


def test_vip_is_not_firewall_management_and_has_one_review_row():
    name = "synthetic-vip"
    policy = FGFirewallPolicy(policy_id=7, action="accept", dstaddr=[name], srcaddr=["all"], service=["ALL"])
    for forwarding in ("enable", "disable"):
        vip = FGVIP(name=name, extip="8.8.8.8", portforward=forwarding,
                    protocol="tcp", extport="8080" if forwarding == "enable" else None,
                    mappedport="22" if forwarding == "enable" else None, mappedip=["10.0.0.7"])
        config = FortiGateConfig(nat={"vips": [vip]}, firewall={"firewall_policies": [policy]})
        assert find_fortigate_exposure(config) == []
        row, = find_fortigate_inbound_nat_risks(config)
        assert row["name"] == name
        assert row["services"] == "ALL"
        assert row["mapping"] == ("TCP 8080" if forwarding == "enable" else "Full-address DNAT")
        assert "targets" not in row
        assert "listeners" in row["note"]
