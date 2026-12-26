"""Regression tests for scoped findings, blocker isolation, and coverage classification."""
from __future__ import annotations

from dataclasses import replace

import pytest

from fwmigrate.conversion.palo_alto_to_fortigate.application import prepare_design
from .helpers import render_plan
from fwmigrate.conversion.palo_alto_to_fortigate.models import FGMigrationPlan, FGPlannedItem, FGScopedFinding
from fwmigrate.conversion.palo_alto_to_fortigate.options import FGMigrationOptions
from fwmigrate.conversion.palo_alto_to_fortigate.planning.source_scope import identity
from fwmigrate.conversion.palo_alto_to_fortigate.rendering.renderer import FGCLIRenderer
from fwmigrate.conversion.palo_alto_to_fortigate.validation import validate_plan
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.vendors.palo_alto.model.source import PANExtractionIssue
from fwmigrate.vendors.palo_alto.source_model import PANScope, pan_scope_identity
from fwmigrate.vendors.palo_alto.validation.models import PANOSValidationIssue, PANOSValidationResult


def _analyze(xml: str):
    register_builtin_source_reporters()
    return source_reporters.get("palo_alto").analyze_source(xml)


def _options(analysis, *, include_interfaces: bool = True) -> dict:
    scope = next(s for s in analysis.config.scopes if s.kind == "vsys" and s.name == "vsys1")
    policy_settings = {
        identity(rule, "policy"): {"schedule": "always"}
        for rule in analysis.config.security_rules
        if rule.scope and rule.scope.name == "vsys1"
    }
    opts = {
        "source_scope": pan_scope_identity(scope),
        "vdom": "root",
        "zones": {"trust": "inside", "untrust": "outside"},
        "profile": {
            "fortios_version": "7.4.6",
            "operating_mode": "nat",
            "ngfw_mode": "profile-based",
            "nat_mode": "central",
            "vdom_mode": "single",
            "ports": ["port1", "port2"],
        },
        "policy_settings": policy_settings,
    }
    if include_interfaces:
        opts["interfaces"] = {"ethernet1/1": "port1", "ethernet1/2": "port2"}
    return opts


def _base_xml(*, extra_address: str = "", extra_network: str = "", extra_vsys: str = "", nat_rules: str = "") -> str:
    return f"""\
<config version="11.1.0">
  <devices>
    <entry name="fw1">
      <network>
        <interface>
          <ethernet>
            <entry name="ethernet1/1"><layer3><ip><entry name="10.0.0.1/24"/></ip></layer3></entry>
            <entry name="ethernet1/2"><layer3><ip><entry name="192.0.2.1/24"/></ip></layer3></entry>
          </ethernet>
        </interface>
        {extra_network}
      </network>
      <vsys>
        <entry name="vsys1">
          <import><network><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></network></import>
          <address>
            <entry name="valid_net"><ip-netmask>10.0.0.0/24</ip-netmask></entry>
            {extra_address}
          </address>
          <address-group>
            <entry name="clients"><static><member>valid_net</member></static></entry>
          </address-group>
          <service>
            <entry name="web_svc"><protocol><tcp><port>443</port></tcp></protocol></entry>
          </service>
          <zone>
            <entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
            <entry name="untrust"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
          </zone>
          <rulebase>
            <security>
              <rules>
                <entry name="allow-web">
                  <from><member>trust</member></from>
                  <to><member>untrust</member></to>
                  <source><member>clients</member></source>
                  <destination><member>any</member></destination>
                  <source-user><member>any</member></source-user>
                  <application><member>any</member></application>
                  <service><member>web_svc</member></service>
                  <category><member>any</member></category>
                  <action>allow</action>
                  <rule-type>universal</rule-type>
                  <negate-source>no</negate-source>
                  <negate-destination>no</negate-destination>
                  <disabled>no</disabled>
                  <log-start>no</log-start>
                  <log-end>yes</log-end>
                </entry>
              </rules>
            </security>
            {nat_rules}
          </rulebase>
        </entry>
        {extra_vsys}
      </vsys>
    </entry>
  </devices>
</config>"""


def test_valid_objects_convert_despite_unrelated_vpn_validation_and_topology_errors():
    xml = _base_xml(
        extra_network="""
        <tunnel>
          <ipsec>
            <entry name="vpn-1">
              <auto-key><proxy-id><entry name="p1"><protocol><tcp><local-port>not-a-port</local-port></tcp></protocol></entry></proxy-id></auto-key>
            </entry>
          </ipsec>
        </tunnel>"""
    )
    analysis = _analyze(xml)
    assert any(i.severity == "error" and i.domain == "ipsec-tunnel" for i in analysis.validation.issues)

    # Omit interface mappings too so topology is incomplete while objects stay valid.
    review = prepare_design(analysis, _options(analysis, include_interfaces=False), "digest-vpn")
    items = review["draft"]["configuration"]
    by_name = {(i["family"], i["source_name"]): i for i in items}

    assert by_name[("address", "valid_net")]["render_disposition"] == "CREATE"
    assert by_name[("address", "valid_net")]["coverage_status"] == "CONVERTED"
    assert by_name[("address_group", "clients")]["render_disposition"] == "CREATE"
    assert by_name[("service", "web_svc")]["render_disposition"] == "CREATE"
    assert by_name[("policy", "allow-web")]["render_disposition"] == "BLOCK"
    assert any(f["scope"] == "TRAFFIC_REGION" for f in review["draft"]["scoped_findings"])


def test_item_scoped_validation_error_blocks_only_affected_item_and_dependents():
    xml = _base_xml(
        extra_address='<entry name="bad_net"><ip-netmask>999.999.999.999/32</ip-netmask></entry>'
    ).replace(
        "<static><member>valid_net</member></static>",
        "<static><member>valid_net</member><member>bad_net</member></static>",
    )
    analysis = _analyze(xml)
    assert any(i.severity == "error" and i.source_name == "bad_net" for i in analysis.validation.issues)

    review = prepare_design(analysis, _options(analysis), "digest-item")
    by_name = {(i["family"], i["source_name"]): i for i in review["draft"]["configuration"]}

    assert by_name[("address", "valid_net")]["render_disposition"] == "CREATE"
    assert by_name[("service", "web_svc")]["render_disposition"] == "CREATE"
    assert by_name[("address", "bad_net")]["render_disposition"] == "BLOCK"
    assert by_name[("address", "bad_net")]["coverage_status"] == "BLOCKED"
    assert by_name[("address_group", "clients")]["render_disposition"] == "BLOCK"
    assert by_name[("policy", "allow-web")]["render_disposition"] == "BLOCK"


def test_out_of_scope_validation_error_does_not_block_selected_vsys():
    xml = _base_xml(
        extra_vsys="""
        <entry name="vsys2">
          <address>
            <entry name="vsys2_bad"><ip-netmask>not-an-ip</ip-netmask></entry>
          </address>
        </entry>"""
    )
    analysis = _analyze(xml)
    assert any(
        i.severity == "error" and i.source_name == "vsys2_bad" and i.scope_identity == "vsys:vsys2:device:fw1"
        for i in analysis.validation.issues
    )

    review = prepare_design(analysis, _options(analysis), "digest-vsys2")
    items = review["draft"]["configuration"]
    by_name = {(i["family"], i["source_name"]): i for i in items}

    assert by_name[("address", "valid_net")]["render_disposition"] == "CREATE"
    assert by_name[("service", "web_svc")]["render_disposition"] == "CREATE"
    assert by_name[("policy", "allow-web")]["render_disposition"] == "CREATE"
    assert review["draft"]["findings"] == []
    assert any(f["scope"] == "INFORMATIONAL" for f in review["draft"]["scoped_findings"])


def test_scoped_extraction_issue_blocks_traffic_while_unbounded_remains_global_fatal():
    analysis = _analyze(_base_xml())
    device_scope = PANScope(kind="device", name="fw1", device_name="fw1")
    scoped_broken = replace(
        analysis,
        config=analysis.config.model_copy(
            update={
                "extraction_issues": [
                    PANExtractionIssue(
                        source_path="config/devices/entry/network/tunnel/ipsec",
                        source_name="vpn-1",
                        source_order=1,
                        scope=device_scope,
                        domain="ipsec-tunnel",
                        exception_type="ValueError",
                        message="Broken tunnel XML",
                    )
                ]
            }
        ),
    )
    review = prepare_design(scoped_broken, _options(analysis), "digest-scoped-extract")
    by_name = {(i["family"], i["source_name"]): i for i in review["draft"]["configuration"]}
    assert by_name[("address", "valid_net")]["render_disposition"] == "CREATE"
    assert by_name[("service", "web_svc")]["render_disposition"] == "CREATE"
    assert by_name[("policy", "allow-web")]["render_disposition"] == "BLOCK"
    assert review["draft"]["findings"] == []

    unbounded_broken = replace(
        analysis,
        config=analysis.config.model_copy(
            update={
                "extraction_issues": [
                    PANExtractionIssue(
                        source_path="config/devices/entry/vsys/entry/address",
                        source_name="valid_net",
                        source_order=1,
                        exception_type="ValueError",
                        message="Unbounded extraction error",
                    )
                ]
            }
        ),
    )
    unbounded_review = prepare_design(unbounded_broken, _options(analysis), "digest-unbounded")
    assert "Source extraction or topology is incomplete; correct the source before executable conversion." in unbounded_review["draft"]["findings"]
    assert all(
        i["render_disposition"] == "BLOCK"
        for i in unbounded_review["draft"]["configuration"]
        if i["family"] in {"address", "service", "policy"}
    )


def test_disabled_nat_rule_reports_inactive_coverage_and_does_not_block_policy():
    xml = _base_xml(
        nat_rules="""
        <nat>
          <rules>
            <entry name="disabled-snat">
              <from><member>trust</member></from>
              <to><member>untrust</member></to>
              <source><member>valid_net</member></source>
              <destination><member>any</member></destination>
              <service>any</service>
              <disabled>yes</disabled>
              <source-translation>
                <dynamic-ip-and-port><interface-address><interface>ethernet1/2</interface><ip>192.0.2.1</ip></interface-address></dynamic-ip-and-port>
              </source-translation>
            </entry>
          </rules>
        </nat>"""
    )
    analysis = _analyze(xml)
    _, rendered, _ = render_plan(analysis, _options(analysis))
    by_family = {}
    for row in rendered.report["items"]:
        by_family.setdefault(row["family"], []).append(row)

    inactive = by_family["inactive_nat"]
    assert len(inactive) == 1
    assert inactive[0]["coverage_status"] == "INACTIVE"
    assert by_family["policy"][0]["render_disposition"] == "CREATE"
    assert by_family["policy"][0]["coverage_status"] == "CONVERTED"
    assert "central-snat-map" not in rendered.text
    assert rendered.report["coverage_summary"]["INACTIVE"] == 1


def test_validate_plan_still_enforces_required_fields_with_unrelated_scoped_finding():
    bad_address = FGPlannedItem(
        key="addr-1",
        family="address",
        source_scope="vsys:vsys1:device:fw1",
        source_name="bad-addr",
        source_path="config/devices/entry/vsys/entry/address",
        target_name="bad-addr",
        target_vdom="root",
        section="firewall address",
        settings=(("type", ("ipmask",)),),  # missing subnet/start-ip/fqdn
        disposition="CREATE",
    )
    finding = FGScopedFinding(
        code="SOURCE_VALIDATION_TRAFFIC",
        message="Unrelated VPN issue",
        severity="error",
        scope="TRAFFIC_REGION",
        affected_families=("policy",),
    )
    plan = FGMigrationPlan(items=(bad_address,), scoped_findings=(finding,))
    with pytest.raises(ValueError, match="Address requires an explicit target value"):
        validate_plan(plan)


def test_draft_digest_changes_when_scoped_findings_change():
    analysis = _analyze(_base_xml())
    opts = _options(analysis)
    clean_review = prepare_design(analysis, opts, "same-digest")

    vsys_scope = next(s for s in analysis.config.scopes if s.kind == "vsys")
    with_issue = replace(
        analysis,
        validation=PANOSValidationResult(
            issues=(
                *analysis.validation.issues,
                PANOSValidationIssue(
                    severity="error",
                    domain="ipsec-tunnel",
                    message="Simulated tunnel error",
                    source_path="config/devices/entry/network/tunnel/ipsec",
                    source_name="vpn-1",
                    source_scope=vsys_scope,
                    scope_identity=pan_scope_identity(vsys_scope),
                    object_type="ipsec-tunnel",
                ),
            )
        ),
    )
    dirty_review = prepare_design(with_issue, opts, "same-digest")
    assert clean_review["draft"]["digest"] != dirty_review["draft"]["digest"]
    assert len(dirty_review["draft"]["scoped_findings"]) > len(clean_review["draft"]["scoped_findings"])
    # Ensure FGCLIRenderer handles options object too.
    assert FGCLIRenderer().render(
        FGMigrationPlan(items=(), scoped_findings=()), FGMigrationOptions(**opts)
    ).report["plan_status"] == "READY_NO_CHANGES"
