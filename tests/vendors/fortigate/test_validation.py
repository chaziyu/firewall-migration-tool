from tests.support.fortigate import validate_fortigate_source
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface, FGInterfaceSecondaryIP
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig


def test_public_facing_management_access_warns_for_wan_and_public_ips():
    config = FortiGateConfig(
        network={
            "interfaces": [
                FGInterface(name="wan1", role="wan", ip="198.51.100.2 255.255.255.0", allowaccess=["https", "ssh", "ping"]),
                FGInterface(name="port2", role="lan", ip="1.1.1.2 255.255.255.0", allowaccess=["http"]),
                FGInterface(name="port3", role="lan", ip="192.168.10.1 255.255.255.0", allowaccess=["https", "ssh"]),
                FGInterface(name="cgnat1", ip="100.64.1.2 255.255.255.0", allowaccess=["https"]),
                FGInterface(
                    name="sec_pub",
                    ip="10.0.0.1 255.255.255.0",
                    secondary_ips=[FGInterfaceSecondaryIP(id=1, ip="9.9.9.9 255.255.255.0", allowaccess=["telnet"])],
                ),
            ],
        }
    )
    result = validate_fortigate_source(config)
    exposed = [issue for issue in result.issues if issue.domain == "interface" and issue.field == "allowaccess"]
    assert [issue.object_name for issue in exposed] == ["wan1", "port2", "sec_pub"]
    assert "https, ssh" in exposed[0].message
    assert "http" in exposed[1].message
    assert "telnet" in exposed[2].message

import unittest

from fwmigrate.vendors.fortigate.model.objects.address import FGAddress
from fwmigrate.vendors.fortigate.model.nat.vip import FGVIP, FGVIPRealServer
from fwmigrate.vendors.fortigate.validation.models import ValidationSeverity


class VIPValidationTest(unittest.TestCase):
    def _issues(self, vip, addresses=()):
        return validate_fortigate_source(FortiGateConfig(nat={"vips": [vip]}, objects={"addresses": list(addresses)})).issues

    def test_one_backend_with_ip_has_no_warning(self):
        self.assertFalse(self._issues(
            FGVIP(
                name="mwg",
                type="server-load-balance",
                realservers=[FGVIPRealServer(ip="192.168.169.131")],
            )
        ))

    def test_one_backend_with_address_has_no_warning(self):
        self.assertFalse(self._issues(
            FGVIP(
                name="qradartest",
                type="server-load-balance",
                realservers=[FGVIPRealServer(address="backend-address")],
            ),
            addresses=[FGAddress(name="backend-address")],
        ))

    def test_two_backends_have_no_warning(self):
        self.assertFalse(self._issues(
            FGVIP(
                name="vip",
                type="load-balance",
                realservers=[
                    FGVIPRealServer(ip="192.0.2.10"),
                    FGVIPRealServer(ip="192.0.2.11"),
                ],
            )
        ))

    def test_zero_backends_warns(self):
        issues = self._issues(FGVIP(name="vip", type="server-load-balance"))

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].severity, ValidationSeverity.WARNING)
        self.assertEqual(issues[0].domain, "vip")
        self.assertEqual(issues[0].field, "realservers")
        self.assertEqual(
            issues[0].message,
            "Load-balancing VIP has no configured real-server backend with an IP or address.",
        )

    def test_backend_without_ip_or_address_warns(self):
        issues = self._issues(
            FGVIP(
                name="vip",
                type="server-load-balance",
                realservers=[FGVIPRealServer(port=443)],
            )
        )

        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].field, "realservers")

    def test_static_nat_vip_is_not_checked(self):
        self.assertFalse(self._issues(FGVIP(name="vip", type="static-nat")))


if __name__ == "__main__":
    unittest.main()

from fwmigrate.vendors.fortigate.validation.index import ValidationIssueIndex
from fwmigrate.vendors.fortigate.validation.models import (
    ValidationFinding, FindingCode,
    ValidationResult,
)


def issue(domain: str, vdom: str, name: str, message: str) -> ValidationFinding:
    return ValidationFinding(FindingCode.SOURCE_MALFORMED,
        severity=ValidationSeverity.WARNING,
        domain=domain,
        vdom=vdom,
        object_name=name,
        message=message,
    )


def test_lookup_is_scoped_by_vdom_and_domain():
    validation = ValidationResult(
        findings=tuple([
            issue("address", "root", "same", "root address"),
            issue("address", "tenant", "same", "tenant address"),
            issue("policy", "root", "same", "root policy"),
        ])
    )
    index = ValidationIssueIndex(validation)

    assert [item.message for item in index.issues_for("root", ["same"])] == [
        "root address",
        "root policy",
    ]
    assert [
        item.message
        for item in index.issues_for("root", ["same"], domains=["policy"])
    ] == ["root policy"]
    assert [item.message for item in index.issues_for("tenant", ["same"])] == [
        "tenant address",
    ]


def test_lookup_preserves_issue_order_for_multiple_names_and_duplicates():
    validation = ValidationResult(
        findings=tuple([
            issue("policy", "root", "second", "second one"),
            issue("address", "root", "first", "first one"),
            issue("policy", "root", "first", "first two"),
            issue("policy", "root", "second", "second two"),
        ])
    )
    index = ValidationIssueIndex(validation)

    assert [item.message for item in index.issues_for("root", ["first", "second"])] == [
        "second one",
        "first one",
        "first two",
        "second two",
    ]


def test_lookup_without_names_returns_all_vdom_issues():
    validation = ValidationResult(
        findings=tuple([
            issue("address", "root", "one", "one"),
            issue("address", "tenant", "two", "two"),
            issue("policy", "root", "three", "three"),
        ])
    )
    index = ValidationIssueIndex(validation)

    assert [item.message for item in index.issues_for("root", [])] == [
        "one",
        "three",
    ]


def test_lookup_returns_empty_for_unknown_object_or_domain():
    index = ValidationIssueIndex(
        ValidationResult(
            findings=tuple([issue("address", "root", "known", "known")])
        )
    )

    assert index.issues_for("root", ["missing"]) == []
    assert index.issues_for("root", ["known"], domains=["policy"]) == []


def test_runtime_interface_nat_is_not_a_configuration_warning():
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    source = """config system interface
    edit "wan1"
        set vdom "root"
        set ip 192.0.2.2 255.255.255.0
    next
    edit "wan2"
        set vdom "root"
        set ip 198.51.100.2 255.255.255.0
    next
    edit "lan"
        set vdom "root"
        set ip 10.0.0.1 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "multi-egress"
        set srcintf "lan"
        set dstintf "wan1" "wan2"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
    next
end
"""
    analysis = FortiGateSourceReporter().analyze_source(source)
    assert any("runtime-path dependent" in message for nat in analysis.derived.nat for message in nat.issues)
    assert not any("runtime-path dependent" in issue.message for issue in analysis.validation.issues)
    missing = FortiGateSourceReporter().analyze_source(source.replace('set dstintf "wan1" "wan2"', 'set dstintf "wan1" "missing"'))
    assert any("missing" in issue.message for issue in missing.validation.issues)
