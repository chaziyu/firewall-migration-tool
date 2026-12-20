"""End-to-end conversion, fail-closed checks, target snapshot, and CLI tests for Check Point -> PAN-OS."""

from copy import deepcopy
import json

from click.testing import CliRunner

from fwmigrate.conversion.checkpoint_to_palo_alto import (
    CPPANMigrationOptions,
    CheckPointToPaloAltoPlanner,
)
from fwmigrate.conversion.checkpoint_to_palo_alto.application import (
    approve_design,
    build_artifact,
    build_review,
    run_migration_pipeline,
)
from fwmigrate.main import cli
from fwmigrate.source_reporting import source_reporters


def _cp_bundle(extra_responses=None, *, multi_domain=False):
    responses = [
        {
            "command": "show-packages",
            "data": {
                "objects": [
                    {
                        "uid": "pkg-1",
                        "name": "Standard",
                        "access-layers": [{"uid": "layer-1", "name": "Network"}],
                    }
                ]
            },
        },
        {
            "command": "show-hosts",
            "data": {
                "objects": [
                    {"uid": "h-web", "name": "Web_Srv", "ipv4-address": "10.0.0.10"},
                    {"uid": "h-pub", "name": "Pub_Web", "ipv4-address": "198.51.100.10"},
                    {"uid": "h-nat-src", "name": "Nat_Pool_Ip", "ipv4-address": "198.51.100.20"},
                ]
            },
        },
        {
            "command": "show-networks",
            "data": {
                "objects": [
                    {"uid": "n-lan", "name": "LAN_Net", "subnet4": "10.0.0.0", "mask-length4": 24},
                    {"uid": "n-dmz", "name": "DMZ_Net", "subnet4": "10.1.0.0", "mask-length4": 24},
                ]
            },
        },
        {
            "command": "show-address-ranges",
            "data": {
                "objects": [
                    {"uid": "r-1", "name": "Guest_Range", "ipv4-address-first": "10.2.0.10", "ipv4-address-last": "10.2.0.20"},
                ]
            },
        },
        {
            "command": "show-dns-domains",
            "data": {
                "objects": [
                    {"uid": "d-1", "name": "api.example.com", "is-sub-domain": False},
                ]
            },
        },
        {
            "command": "show-groups",
            "data": {
                "objects": [
                    {"uid": "g-servers", "name": "App_Servers", "members": ["h-web", "n-dmz"]},
                ]
            },
        },
        {
            "command": "show-services-tcp",
            "data": {
                "objects": [
                    {"uid": "s-app", "name": "TCP_8443", "port": "8443"},
                ]
            },
        },
        {
            "command": "show-services-udp",
            "data": {
                "objects": [
                    {"uid": "s-dns", "name": "UDP_5353", "port": "5353"},
                ]
            },
        },
        {
            "command": "show-service-groups",
            "data": {
                "objects": [
                    {"uid": "sg-1", "name": "App_Svcs", "members": ["s-app", "s-dns"]},
                ]
            },
        },
        {
            "command": "show-access-rulebase",
            "package": "Standard",
            "layer": "Network",
            "data": {
                "rulebase": [
                    {
                        "uid": "r-allow",
                        "rule-number": 1,
                        "name": "Allow_App",
                        "enabled": True,
                        "source": [{"uid": "n-lan", "name": "LAN_Net"}],
                        "destination": [{"uid": "h-web", "name": "Web_Srv"}],
                        "service": [{"uid": "s-app", "name": "TCP_8443"}],
                        "action": {"name": "Accept"},
                        "track": {"name": "Log"},
                    },
                    {
                        "uid": "r-http",
                        "rule-number": 2,
                        "name": "Drop_Predef_HTTP",
                        "enabled": True,
                        "source": [{"uid": "g-servers", "name": "App_Servers"}],
                        "destination": [{"name": "Any"}],
                        "service": [{"name": "http"}],
                        "action": {"name": "Drop"},
                    },
                    {
                        "uid": "r-disabled",
                        "rule-number": 3,
                        "name": "Disabled_Rule",
                        "enabled": False,
                        "source": [{"name": "Any"}],
                        "destination": [{"name": "Any"}],
                        "service": [{"name": "Any"}],
                        "action": {"name": "Accept"},
                    },
                ]
            },
        },
        {
            "command": "show-nat-rulebase",
            "package": "Standard",
            "data": {
                "rulebase": [
                    {
                        "uid": "nat-hide",
                        "rule-number": 1,
                        "name": "Hide_LAN",
                        "enabled": True,
                        "method": "hide",
                        "original-source": [{"uid": "n-lan", "name": "LAN_Net"}],
                        "original-destination": [{"name": "Any"}],
                        "translated-source": [{"uid": "h-nat-src", "name": "Nat_Pool_Ip"}],
                    },
                    {
                        "uid": "nat-dnat",
                        "rule-number": 2,
                        "name": "DNAT_Web",
                        "enabled": False,
                        "method": "static",
                        "original-source": [{"name": "Any"}],
                        "original-destination": [{"uid": "h-pub", "name": "Pub_Web"}],
                        "translated-destination": [{"uid": "h-web", "name": "Web_Srv"}],
                    },
                ]
            },
        },
        {
            "command": "gaia/cli",
            "gateway": "cp-gw1",
            "data": {
                "cli_text": "\n".join(
                    [
                        "set interface eth0 ipv4-address 10.0.0.1 mask-length 24",
                        "set interface eth0 state on",
                        "set interface eth1 ipv4-address 198.51.100.1 mask-length 24",
                        "set interface eth1 state on",
                        "set static-route 172.16.0.0/16 nexthop gateway address 10.0.0.254 on",
                    ]
                )
            },
        },
    ]
    if extra_responses:
        responses.extend(extra_responses)

    bundle = {
        "format": "checkpoint-export-v1",
        "api-version": "1.8.1",
        "responses": responses,
        "collection_completeness": {
            "show-hosts": {"command": "show-hosts", "status": "SUCCESS_WITH_DATA", "complete": True},
            "show-networks": {"command": "show-networks", "status": "SUCCESS_WITH_DATA", "complete": True},
            "show-access-rulebase": {"command": "show-access-rulebase", "package": "Standard", "layer": "Network", "status": "SUCCESS_WITH_DATA", "complete": True},
            "show-nat-rulebase": {"command": "show-nat-rulebase", "package": "Standard", "status": "SUCCESS_WITH_DATA", "complete": True},
        },
    }
    if multi_domain:
        for resp in bundle["responses"]:
            if resp["command"] == "show-hosts":
                resp["domain"] = "Corp"
        bundle["responses"].append(
            {
                "command": "show-hosts",
                "domain": "Branch",
                "data": {"objects": [{"uid": "h-br", "name": "Branch_Host", "ipv4-address": "10.99.0.1"}]},
            }
        )
    return bundle


def _analyze(bundle):
    return source_reporters.get("checkpoint").analyze_source(json.dumps(bundle))


def test_checkpoint_to_palo_alto_end_to_end_set_generation():
    analysis = _analyze(_cp_bundle())
    options = CPPANMigrationOptions(
        interface_mapping={"eth0": "ethernet1/1", "eth1": "ethernet1/2"},
        zone_mapping={"eth0": "trust", "eth1": "untrust"},
    )
    plan, rendered, _ = run_migration_pipeline(analysis, options)

    text = rendered.command_text
    assert "set vsys vsys1 address Web_Srv ip-netmask 10.0.0.10/32" in text
    assert "set vsys vsys1 address LAN_Net ip-netmask 10.0.0.0/24" in text
    assert "set vsys vsys1 address Guest_Range ip-range 10.2.0.10-10.2.0.20" in text
    assert "set vsys vsys1 address api.example.com fqdn api.example.com" in text
    assert "set vsys vsys1 address-group App_Servers static" in text
    assert "set vsys vsys1 service TCP_8443 protocol tcp port 8443" in text
    assert "set vsys vsys1 service UDP_5353 protocol udp port 5353" in text
    assert "set vsys vsys1 service-group App_Svcs members" in text
    assert "set network interface ethernet ethernet1/1 layer3 ip 10.0.0.1/24" in text
    assert "set vsys vsys1 zone trust network layer3 ethernet1/1" in text
    assert "set network virtual-router default routing-table ip static-route" in text
    assert "172.16.0.0/16" in text
    assert "nexthop ip-address 10.0.0.254" in text
    assert "set vsys vsys1 rulebase security rules Allow_App" not in text
    assert "action allow" not in text
    assert "set vsys vsys1 rulebase security rules Drop_Predef_HTTP" not in text
    assert "action drop" not in text
    assert "Disabled_Rule" not in text
    assert "set vsys vsys1 rulebase nat rules Hide_LAN source-translation dynamic-ip-and-port translated-address Nat_Pool_Ip" not in text
    assert "set vsys vsys1 nat-rule DNAT_Web" not in text

    disabled_rows = [r for r in plan.items if r.family == "inactive_policy"]
    assert len(disabled_rows) == 1
    assert "SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED" in disabled_rows[0].blockers


def test_checkpoint_to_palo_alto_fail_closed_cases():
    # 1. Multi-domain without explicit source_domain blocks planning cleanly
    multi_analysis = _analyze(_cp_bundle(multi_domain=True))
    multi_plan = CheckPointToPaloAltoPlanner().plan(
        multi_analysis.config,
        multi_analysis.derived,
        CPPANMigrationOptions(),
    )
    assert any(f.code == "SOURCE_DOMAIN_REQUIRED" and f.blocking for f in multi_plan.findings)

    # 2. Inline layer, negated rule, IPv6 host, disabled NAT fail closed
    bundle = _cp_bundle()
    for resp in bundle["responses"]:
        if resp["command"] == "show-hosts":
            resp["data"]["objects"].append({"uid": "h-v6", "name": "Host_V6", "ipv6-address": "2001:db8::1"})
        elif resp["command"] == "show-access-rulebase":
            resp["data"]["rulebase"].extend(
                [
                    {
                        "uid": "r-neg",
                        "rule-number": 4,
                        "name": "Negated_Src",
                        "enabled": True,
                        "source": [{"uid": "n-lan", "name": "LAN_Net"}],
                        "source-negate": True,
                        "destination": [{"name": "Any"}],
                        "service": [{"name": "Any"}],
                        "action": {"name": "Accept"},
                    },
                    {
                        "uid": "r-inline",
                        "rule-number": 5,
                        "name": "Has_Inline",
                        "enabled": True,
                        "inline-layer": {"uid": "il-1", "name": "InlineLayer"},
                        "source": [{"name": "Any"}],
                        "destination": [{"name": "Any"}],
                        "service": [{"name": "Any"}],
                        "action": {"name": "Accept"},
                    },
                ]
            )
        elif resp["command"] == "show-nat-rulebase":
            resp["data"]["rulebase"].append(
                {
                    "uid": "nat-dis",
                    "rule-number": 3,
                    "name": "Disabled_NAT",
                    "enabled": False,
                    "method": "static",
                    "original-source": [{"uid": "h-web", "name": "Web_Srv"}],
                    "translated-source": [{"uid": "h-nat-src", "name": "Nat_Pool_Ip"}],
                }
            )
    analysis = _analyze(bundle)
    plan = CheckPointToPaloAltoPlanner().plan(analysis.config, analysis.derived, CPPANMigrationOptions())
    by_name = {r.source_name: r for r in plan.items}
    assert "IPV6_ADDRESS_UNSUPPORTED" in by_name["Host_V6"].blockers
    assert "NEGATED_POLICY_CRITERIA_UNSUPPORTED" in by_name["Negated_Src"].blockers
    assert "INLINE_LAYER_UNSUPPORTED" in by_name["Has_Inline"].blockers
    assert "SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED" in by_name["Disabled_NAT"].blockers


def test_checkpoint_to_palo_alto_target_snapshot_comparison_and_review():
    from tests.support.web import complete_checkpoint_scope

    analysis = _analyze(complete_checkpoint_scope(_cp_bundle()))
    target_xml = """<config version="11.1.0">
  <devices>
    <entry name="localhost.localdomain">
      <vsys>
        <entry name="vsys1">
          <address>
            <entry name="Web_Srv">
              <ip-netmask>10.0.0.10/32</ip-netmask>
            </entry>
            <entry name="LAN_Net">
              <ip-netmask>10.9.9.0/24</ip-netmask>
            </entry>
          </address>
          <rulebase>
            <security>
              <rules>
                <entry name="Existing_Rule">
                  <from><member>any</member></from>
                  <to><member>any</member></to>
                  <source><member>any</member></source>
                  <destination><member>any</member></destination>
                  <service><member>any</member></service>
                  <action>allow</action>
                </entry>
              </rules>
            </security>
          </rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>"""
    target_analysis = source_reporters.get("palo_alto").analyze_source(target_xml)
    review = build_review(
        analysis,
        {"target_vsys": "vsys1"},
        "src-digest-1",
        target=target_analysis,
        target_source_text=target_xml,
    )
    by_name = {r.source_name: r for r in review["plan"].items}
    assert by_name["Web_Srv"].target_disposition == "REUSE"
    assert "TARGET_OBJECT_CONFLICT" in by_name["LAN_Net"].blockers
    assert "TARGET_SECURITY_RULEBASE_NOT_EMPTY" in by_name["Allow_App"].blockers

    # Clean empty target allows approve & build of selected non-blocked items
    clean_xml = deepcopy(target_xml).replace("10.9.9.0/24", "10.0.0.0/24").split("<rulebase>")[0] + "</entry></vsys></entry></devices></config>"
    clean_target = source_reporters.get("palo_alto").analyze_source(clean_xml)
    clean_review = build_review(
        analysis,
        {"target_vsys": "vsys1"},
        "src-digest-2",
        target=clean_target,
        target_source_text=clean_xml,
    )
    selectable = [
        r["key"]
        for r in clean_review["report"]["items"]
        if r["render_disposition"] in {"CREATE", "CONFIGURE", "REUSE"}
    ]
    approval = approve_design(clean_review, clean_review["draft"], selectable)
    artifact = build_artifact(
        analysis,
        {"target_vsys": "vsys1"},
        "src-digest-2",
        approval,
        target=clean_target,
        target_source_text=clean_xml,
    )
    assert artifact["deployment_available"] is False
    assert "set vsys vsys1 address Guest_Range" in artifact["command_text"]


def test_checkpoint_to_palo_alto_cli_migrate(tmp_path):
    src_file = tmp_path / "cp_export.json"
    out_dir = tmp_path / "pan_out"
    src_file.write_text(json.dumps(_cp_bundle()), encoding="utf-8")

    result = CliRunner().invoke(
        cli,
        [
            "migrate",
            "--input",
            str(src_file),
            "--source-vendor",
            "checkpoint",
            "--target-vendor",
            "palo_alto",
            "--format",
            "set",
            "--output",
            str(out_dir),
        ],
    )
    assert result.exit_code == 0, result.output
    out_file = out_dir / "palo_alto_config.set"
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "set vsys vsys1 address Web_Srv ip-netmask 10.0.0.10/32" in content
    assert "set vsys vsys1 rulebase security rules Allow_App" not in content


def test_active_dnat_blocks_incomplete_nat_and_dependent_policy_export():
    from fwmigrate.conversion.checkpoint_to_palo_alto.plan_dependencies import dispositions

    bundle = _cp_bundle()
    for response in bundle["responses"]:
        if response["command"] == "show-nat-rulebase":
            response["data"]["rulebase"][1]["enabled"] = True
    analysis = _analyze(bundle)
    plan = CheckPointToPaloAltoPlanner().plan(analysis.config, analysis.derived, CPPANMigrationOptions())
    states = dispositions(plan)
    nat_rows = [row for row in plan.items if row.family in {"nat", "vip"}]
    assert nat_rows and all(states[row.key] == "BLOCK" for row in nat_rows)
    assert any("DNAT_POLICY_AND_INGRESS_EQUIVALENCE_UNVERIFIED" in row.blockers for row in nat_rows)
    assert all(states[row.key] == "BLOCK" for row in plan.items if row.family == "policy")


def test_unknown_nat_method_blocks_instead_of_assuming_static():
    from fwmigrate.conversion.checkpoint_to_palo_alto.plan_dependencies import dispositions

    bundle = _cp_bundle()
    for response in bundle["responses"]:
        if response["command"] == "show-nat-rulebase":
            response["data"]["rulebase"][0]["method"] = "unknown"
    analysis = _analyze(bundle)
    plan = CheckPointToPaloAltoPlanner().plan(analysis.config, analysis.derived, CPPANMigrationOptions())
    states = dispositions(plan)
    assert any("NAT_METHOD_UNSUPPORTED" in row.blockers for row in plan.items)
    assert all(states[row.key] == "BLOCK" for row in plan.items if row.family == "policy")
