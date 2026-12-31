from __future__ import annotations

from unittest.mock import patch

from tests.support.fortigate import build_derived_views
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.objects.service import FGService
from fwmigrate.vendors.fortigate.model.vpn.ipsec import FGIPsecPhase1, FGIPsecPhase2
from fwmigrate.vendors.fortigate.transform.services.models import ServiceTransformIssue
from fwmigrate.vendors.fortigate.transform.vpn.models import VPNSelectorIssue
from fwmigrate.vendors.fortigate.validation.validator import validate_config


def test_supplied_derived_views_do_not_recompute_transforms():
    config = FortiGateConfig()
    config.objects.services.append(
        FGService(vdom="root", name="svc1", protocol="TCP/UDP/SCTP", tcp_portrange="bad-port")
    )
    config.vpn.ipsec_phase1.append(FGIPsecPhase1(vdom="root", name="p1"))
    config.vpn.ipsec_phase2.append(
        FGIPsecPhase2(vdom="root", name="p2", phase1name="p1", src_addr_type="range", src_start_ip="10.0.0.1")
    )
    derived = build_derived_views(config)

    with (
        patch("fwmigrate.vendors.fortigate.transform.transformer.transform_services", side_effect=AssertionError("recomputed services")),
        patch("fwmigrate.vendors.fortigate.transform.transformer.normalize_vpn_phase2", side_effect=AssertionError("recomputed vpn")),
        patch("fwmigrate.vendors.fortigate.transform.transformer.transform_nat", side_effect=AssertionError("recomputed nat")),
        patch("fwmigrate.vendors.fortigate.derived.build_reference_index", side_effect=AssertionError("recomputed refs")),
    ):
        result = validate_config(config, derived=derived)

    svc_findings = [f for f in result.findings if f.domain == "service"]
    vpn_findings = [f for f in result.findings if f.domain == "vpn_phase2"]
    assert len(svc_findings) == 1
    assert svc_findings[0].evidence.upstream_code == "SERVICE_PORT_MALFORMED"
    assert len(vpn_findings) == 1
    assert vpn_findings[0].evidence.upstream_code == "VPN_SELECTOR_RANGE_INCOMPLETE"


def test_missing_optional_upstream_code_stays_none():
    config = FortiGateConfig()
    derived = build_derived_views(config)
    derived.services.issues.append(ServiceTransformIssue(vdom="root", service="s1", message="no code"))
    derived.vpn.issues.append(VPNSelectorIssue(vdom="root", phase2="p2", selector="src", message="no code"))

    before_services = list(derived.services.issues)
    before_vpn = list(derived.vpn.issues)

    result = validate_config(config, derived=derived)

    svc_findings = [f for f in result.findings if f.domain == "service"]
    vpn_findings = [f for f in result.findings if f.domain == "vpn_phase2"]
    assert svc_findings[0].evidence.upstream_code is None
    assert vpn_findings[0].evidence.upstream_code is None
    assert derived.services.issues == before_services
    assert derived.vpn.issues == before_vpn
