from __future__ import annotations

from dataclasses import replace

import pytest

from fwmigrate.vendors.fortigate.derived import DerivedViews, build_derived_views
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.nat.central_snat import FGCentralSNAT
from fwmigrate.vendors.fortigate.model.nat.ip_pool import FGIPPool
from fwmigrate.vendors.fortigate.model.network.interface import FGInterface
from fwmigrate.vendors.fortigate.model.network.zone import FGZone
from fwmigrate.vendors.fortigate.transform.nat.models import (
    NATDiagnostic,
    NATDiagnosticCode,
    NormalizedSourceNAT,
    with_diagnostics,
)
from fwmigrate.vendors.fortigate.validation.validator import validate_config
from fwmigrate.vendors.fortigate.validation.models import ValidationSeverity
from fwmigrate.vendors.fortigate.validation.rules.nat import validate_nat_findings


def _nat_record(
    *,
    translation_type: str = "interface_address",
    diagnostics: tuple[NATDiagnostic, ...] = (),
    policy_id: int | None = 1,
    policy_name: str | None = "p1",
    vdom: str = "root",
) -> NormalizedSourceNAT:
    return with_diagnostics(NormalizedSourceNAT(
        vdom=vdom,
        policy_id=policy_id,
        policy_name=policy_name,
        translation_type=translation_type,
        pool_names=(),
        translated_addresses=(),
        egress_interfaces=("wan1",),
        issues=tuple(d.message for d in diagnostics),
    ), diagnostics)


def _empty_derived(config: FortiGateConfig, nat: tuple[NormalizedSourceNAT, ...]) -> DerivedViews:
    base = build_derived_views(config)
    return replace(base, nat=nat)


def test_nat_classification_is_code_based_not_text_based():
    config = FortiGateConfig()
    findings = []

    # Mutate display messages completely; classification must remain tied to code.
    nat = _nat_record(
        translation_type="interface_address",
        diagnostics=(
            NATDiagnostic(NATDiagnosticCode.RUNTIME_MULTIPLE_EGRESS, "totally different text A"),
            NATDiagnostic(NATDiagnosticCode.RUNTIME_DYNAMIC_ADDRESS, "totally different text B"),
            NATDiagnostic(NATDiagnosticCode.RUNTIME_NONSPECIFIC_EGRESS, "totally different text C"),
            NATDiagnostic(NATDiagnosticCode.POLICY_DISABLED, "custom disabled text"),
            NATDiagnostic(NATDiagnosticCode.UNSUPPORTED_TRANSLATION_SETTINGS, "custom settings text"),
            NATDiagnostic(NATDiagnosticCode.POOL_MISSING, "custom missing text"),
        ),
    )
    validate_nat_findings(config, _empty_derived(config, (nat,)), findings)

    assert len(findings) == 3
    assert findings[0].issue.severity is ValidationSeverity.INFO
    assert findings[0].issue.message == "Migration consideration: source policy is disabled; keep its NAT inactive on the target."
    assert findings[0].evidence.upstream_code == NATDiagnosticCode.POLICY_DISABLED.value

    assert findings[1].issue.severity is ValidationSeverity.WARNING
    assert findings[1].issue.message == "Modeling limitation: custom settings text"
    assert findings[1].evidence.upstream_code == NATDiagnosticCode.UNSUPPORTED_TRANSLATION_SETTINGS.value

    assert findings[2].issue.severity is ValidationSeverity.WARNING
    assert findings[2].issue.message == "custom missing text"
    assert findings[2].evidence.upstream_code == NATDiagnosticCode.POOL_MISSING.value


def test_runtime_suppression_limited_to_interface_address():
    config = FortiGateConfig()
    findings = []

    # On ip_pool translation_type, even runtime codes are not suppressed.
    nat = _nat_record(
        translation_type="ip_pool",
        diagnostics=(
            NATDiagnostic(NATDiagnosticCode.RUNTIME_MULTIPLE_EGRESS, "multi egress"),
        ),
    )
    validate_nat_findings(config, _empty_derived(config, (nat,)), findings)

    assert len(findings) == 1
    assert findings[0].issue.severity is ValidationSeverity.WARNING
    assert findings[0].evidence.upstream_code == NATDiagnosticCode.RUNTIME_MULTIPLE_EGRESS.value


def test_unknown_code_is_not_silently_suppressed():
    config = FortiGateConfig()
    findings = []

    # Simulate an unrecognized code string (e.g. from a newer producer).
    diag = NATDiagnostic(
        code="FUTURE_UNKNOWN_CODE",  # type: ignore[arg-type]
        message="Multiple possible outgoing interfaces exist; interface-address NAT is runtime-path dependent.",
    )
    # Bypass enum .value access only if code is StrEnum; use a minimal object with .value.
    class _FakeCode:
        value = "FUTURE_UNKNOWN_CODE"

    nat = _nat_record(
        translation_type="interface_address",
        diagnostics=(NATDiagnostic(code=_FakeCode(), message=diag.message),),  # type: ignore[arg-type]
    )
    validate_nat_findings(config, _empty_derived(config, (nat,)), findings)

    assert len(findings) == 1
    assert findings[0].issue.severity is ValidationSeverity.WARNING
    assert findings[0].evidence.upstream_code == "FUTURE_UNKNOWN_CODE"


def test_policy_snat_producers_emit_expected_codes():
    config = FortiGateConfig()
    config.network.interfaces.extend([
        FGInterface(vdom="root", name="wan1", ip="192.0.2.1 255.255.255.0", mode="static"),
        FGInterface(vdom="root", name="wan2", mode="dhcp"),
        FGInterface(vdom="root", name="wan3", ip="not-an-ip", mode="static"),
        FGInterface(vdom="root", name="wan4", ip="0.0.0.0 0.0.0.0", mode="static"),
        FGInterface(vdom="root", name="wan5", ip=None, mode="static"),
    ])
    config.network.zones.append(FGZone(vdom="root", name="wan_zone", members=["wan1", "wan2"]))
    config.nat.ip_pools.extend([
        FGIPPool(
            vdom="root", name="pool-overload", startip="198.51.100.1", endip="198.51.100.2",
            type="overload", explicit_fields={"type"}, arp_reply="enable",
        ),
        FGIPPool(
            vdom="root", name="pool-one2one", startip="198.51.100.3", endip=None,
            type="one-to-one", explicit_fields={"type"},
        ),
        FGIPPool(
            vdom="root", name="pool-untyped", startip=None, endip=None,
            nat64="disable", explicit_fields=set(),
        ),
    ])
    config.firewall.firewall_policies.extend([
        # Unsupported NAT46
        FGFirewallPolicy(vdom="root", policy_id=1, name="p-nat46", nat46="enable", status="disable"),
        # Inactive pool + deny + disabled
        FGFirewallPolicy(
            vdom="root", policy_id=2, name="p-inactive-pool", nat="enable", ippool="disable",
            poolname=["pool-overload"], dstintf=["wan1"], action="deny", status="disable",
        ),
        # Pool missing + poolname activation unverified
        FGFirewallPolicy(
            vdom="root", policy_id=3, name="p-missing-pool", nat="enable", ippool=None,
            poolname=["no-such-pool"], dstintf=["wan1"],
        ),
        # Pool overload with unsupported settings
        FGFirewallPolicy(
            vdom="root", policy_id=4, name="p-settings", nat="enable", ippool="enable",
            poolname=["pool-overload"], dstintf=["wan1"],
        ),
        # Pool unsupported type + incomplete range
        FGFirewallPolicy(
            vdom="root", policy_id=5, name="p-type-incomplete", nat="enable", ippool="enable",
            poolname=["pool-one2one"], dstintf=["wan1"],
        ),
        # NAT64 with untyped pool, nat64 disabled, invalid range, unresolved
        FGFirewallPolicy(
            vdom="root", policy_id=6, name="p-nat64", nat64="enable",
            poolname=["pool-untyped"], dstintf=["wan1"], status="disable",
        ),
        # IP pool enabled with no poolname
        FGFirewallPolicy(
            vdom="root", policy_id=7, name="p-empty-pool", nat="enable", ippool="enable",
            poolname=[], dstintf=["wan1"],
        ),
        # Dynamic / missing / invalid / multi egress
        FGFirewallPolicy(
            vdom="root", policy_id=8, name="p-multi", nat="enable",
            dstintf=["wan_zone", "any", "missing-if", "wan3", "wan4", "wan5"],
        ),
    ])

    derived = build_derived_views(config)
    by_name = {n.policy_name: n for n in derived.nat}

    assert [d.code for d in by_name["p-nat46"].diagnostics] == [NATDiagnosticCode.UNSUPPORTED_TRANSLATION_MODE]
    assert {d.code for d in by_name["p-inactive-pool"].diagnostics} == {
        NATDiagnosticCode.POOL_INACTIVE,
        NATDiagnosticCode.DENY_POLICY_INACTIVE,
        NATDiagnosticCode.POLICY_DISABLED,
    }
    assert {d.code for d in by_name["p-missing-pool"].diagnostics} == {
        NATDiagnosticCode.POOL_MISSING,
        NATDiagnosticCode.POOL_ACTIVATION_UNKNOWN,
    }
    assert [d.code for d in by_name["p-settings"].diagnostics] == [
        NATDiagnosticCode.UNSUPPORTED_TRANSLATION_SETTINGS,
    ]
    assert {d.code for d in by_name["p-type-incomplete"].diagnostics} == {
        NATDiagnosticCode.POOL_TYPE_UNSUPPORTED,
        NATDiagnosticCode.POOL_RANGE_INCOMPLETE,
    }
    assert {d.code for d in by_name["p-nat64"].diagnostics} == {
        NATDiagnosticCode.POOL_TYPE_UNKNOWN,
        NATDiagnosticCode.UNSUPPORTED_TRANSLATION_SETTINGS,
        NATDiagnosticCode.POOL_NAT64_DISABLED,
        NATDiagnosticCode.POOL_RANGE_INVALID,
        NATDiagnosticCode.NAT64_UNRESOLVED,
        NATDiagnosticCode.POLICY_DISABLED,
    }
    assert [d.code for d in by_name["p-empty-pool"].diagnostics] == [NATDiagnosticCode.POOL_NAME_MISSING]
    multi = by_name["p-multi"]
    assert multi.translated_addresses == ()  # Dynamic egress stays report-only
    assert {d.code for d in multi.diagnostics} == {
        NATDiagnosticCode.RUNTIME_NONSPECIFIC_EGRESS,
        NATDiagnosticCode.EGRESS_MISSING,
        NATDiagnosticCode.RUNTIME_DYNAMIC_ADDRESS,
        NATDiagnosticCode.EGRESS_IP_INVALID,
        NATDiagnosticCode.EGRESS_IP_UNUSABLE,
        NATDiagnosticCode.EGRESS_IP_MISSING,
        NATDiagnosticCode.RUNTIME_MULTIPLE_EGRESS,
    }
    # Verify legacy .issues property matches diagnostics message projection in order.
    for entry in derived.nat:
        assert entry.issues == tuple(d.message for d in entry.diagnostics)


def test_central_snat_producers_emit_expected_codes():
    config = FortiGateConfig()
    config.nat.central_snat_rules.append(
        FGCentralSNAT(
            vdom="root",
            policy_id=0,
            status="unknown",
            type="unknown",
            nat="unknown",
            raw_extra={"unexpected": "value"},
        )
    )
    derived = build_derived_views(config)
    assert len(derived.central_nat) == 1
    entry = derived.central_nat[0]
    assert [d.code for d in entry.diagnostics] == [
        NATDiagnosticCode.CENTRAL_UNSUPPORTED_SETTINGS,
        NATDiagnosticCode.CENTRAL_MISSING_STATE_OR_FAMILY,
        NATDiagnosticCode.CENTRAL_MISSING_IDENTITY,
        NATDiagnosticCode.CENTRAL_TRANSLATION_MODE_UNKNOWN,
    ]
    assert entry.issues == tuple(d.message for d in entry.diagnostics)
    # Central SNAT must not add new public validation findings in V6.1.
    result = validate_config(config, derived=derived)
    assert not any(f.issue.domain == "nat" for f in result.findings)


@pytest.mark.parametrize("vdom_a,vdom_b", [("vdomA", "vdomB")])
def test_pool_resolution_does_not_cross_vdom_scope(vdom_a: str, vdom_b: str):
    config = FortiGateConfig()
    config.nat.ip_pools.append(
        FGIPPool(vdom=vdom_a, name="shared-name", startip="198.51.100.10", endip="198.51.100.10", type="overload", explicit_fields={"type"})
    )
    config.firewall.firewall_policies.append(
        FGFirewallPolicy(vdom=vdom_b, policy_id=1, name="p-cross", nat="enable", ippool="enable", poolname=["shared-name"], dstintf=["wan1"])
    )
    derived = build_derived_views(config)
    entry = derived.nat[0]
    assert entry.translated_addresses == ()
    assert [d.code for d in entry.diagnostics] == [NATDiagnosticCode.POOL_MISSING]
