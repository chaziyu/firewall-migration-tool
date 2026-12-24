"""End-to-end conversion, fail-closed checks, target snapshot, and CLI tests for Check Point -> FortiGate."""

import json

from click.testing import CliRunner

from fwmigrate.conversion.checkpoint_to_fortigate import (
    CPFGMigrationOptions,
    CheckPointToFortiGatePlanner,
)
from fwmigrate.conversion.checkpoint_to_fortigate.application import (
    approve_design,
    build_artifact,
    build_review,
    run_migration_pipeline,
)
from fwmigrate.main import cli
from fwmigrate.source_reporting import source_reporters


def _cp_bundle(*, multi_domain=False):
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
                    {"uid": "h-snat", "name": "Nat_Pool_Host", "ipv4-address": "198.51.100.20"},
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
                    },
                    {
                        "uid": "r-http",
                        "rule-number": 2,
                        "name": "Deny_HTTP",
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
                        "translated-source": [{"uid": "h-snat", "name": "Nat_Pool_Host"}],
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


def test_checkpoint_to_fortigate_end_to_end_conf_generation():
    analysis = _analyze(_cp_bundle())
    options = CPFGMigrationOptions(
        interface_mapping={"eth0": "port1", "eth1": "port2"},
        zone_mapping={"eth0": "trust", "eth1": "untrust"},
    )
    plan, rendered, _ = run_migration_pipeline(analysis, options)

    text = rendered.command_text
    assert "config firewall address" in text
    assert 'edit "Web_Srv"' in text
    assert 'set subnet "10.0.0.10" "255.255.255.255"' in text
    assert 'edit "LAN_Net"' in text
    assert 'set subnet "10.0.0.0" "255.255.255.0"' in text
    assert 'edit "Guest_Range"' in text
    assert 'set start-ip "10.2.0.10"' in text
    assert 'set fqdn "api.example.com"' in text
    assert "config firewall addrgrp" in text
    assert "config firewall service custom" in text
    assert 'set tcp-portrange "8443"' in text
    assert 'set udp-portrange "5353"' in text
    assert "config firewall service group" in text
    assert "config system interface" in text
    assert "config system zone" in text
    assert "config router static" in text
    assert 'set dst "172.16.0.0" "255.255.0.0"' in text
    assert "config firewall policy" not in text
    assert "config firewall ippool" not in text
    assert 'set type "overload"' not in text
    assert "config firewall vip" not in text
    assert "config firewall central-snat-map" not in text
    assert "Disabled_Rule" not in text

    disabled = [r for r in plan.items if r.family == "inactive_policy"]
    assert len(disabled) == 1
    assert "SOURCE_ITEM_EXPLICITLY_DISABLED_NOT_RENDERED" in disabled[0].blockers


def test_checkpoint_to_fortigate_fail_closed_cases():
    multi = _analyze(_cp_bundle(multi_domain=True))
    multi_plan = CheckPointToFortiGatePlanner().plan(multi.config, multi.derived, CPFGMigrationOptions())
    assert any(f.code == "SOURCE_DOMAIN_REQUIRED" and f.blocking for f in multi_plan.findings)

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
                        "uid": "r-ask",
                        "rule-number": 5,
                        "name": "Ask_Rule",
                        "enabled": True,
                        "source": [{"name": "Any"}],
                        "destination": [{"name": "Any"}],
                        "service": [{"name": "Any"}],
                        "action": {"name": "Ask"},
                    },
                ]
            )
    analysis = _analyze(bundle)
    plan = CheckPointToFortiGatePlanner().plan(analysis.config, analysis.derived, CPFGMigrationOptions())
    by_name = {r.source_name: r for r in plan.items}
    assert "IPV6_ADDRESS_UNSUPPORTED" in by_name["Host_V6"].blockers
    assert "NEGATED_POLICY_CRITERIA_UNSUPPORTED" in by_name["Negated_Src"].blockers
    assert "POLICY_ACTION_UNSUPPORTED" in by_name["Ask_Rule"].blockers


def test_checkpoint_to_fortigate_target_snapshot_comparison_and_review():
    from tests.support.web import complete_checkpoint_scope

    analysis = _analyze(complete_checkpoint_scope(_cp_bundle()))
    bad_target_conf = """config system global
    set hostname "FG-TARGET"
end
config firewall address
    edit "Web_Srv"
        set type ipmask
        set subnet 10.0.0.10 255.255.255.255
    next
end
"""
    bad_target = source_reporters.get("fortigate").analyze_source(bad_target_conf)
    bad_review = build_review(
        analysis,
        {"target_vdom": "root"},
        "src-fg-1",
        target=bad_target,
        target_source_text=bad_target_conf,
    )
    assert any("Central NAT" in str(r.blockers) for r in bad_review["plan"].items)

    good_target_conf = """config system global
    set hostname "FG-TARGET"
end
config system settings
    set central-nat enable
end
config firewall address
    edit "Web_Srv"
        set type ipmask
        set subnet 10.0.0.10 255.255.255.255
    next
    edit "LAN_Net"
        set type ipmask
        set subnet 10.99.0.0 255.255.255.0
    next
end
"""
    good_target = source_reporters.get("fortigate").analyze_source(good_target_conf)
    review = build_review(
        analysis,
        {"target_vdom": "root"},
        "src-fg-2",
        target=good_target,
        target_source_text=good_target_conf,
    )
    by_name = {r.source_name: r for r in review["plan"].items}
    assert by_name["Web_Srv"].target_disposition == "REUSE"
    assert "TARGET_OBJECT_CONFLICT" in by_name["LAN_Net"].blockers

    # Clean matching snapshot allows approval and build
    clean_conf = good_target_conf.replace("10.99.0.0 255.255.255.0", "10.0.0.0 255.255.255.0")
    clean_target = source_reporters.get("fortigate").analyze_source(clean_conf)
    clean_review = build_review(
        analysis,
        {"target_vdom": "root"},
        "src-fg-3",
        target=clean_target,
        target_source_text=clean_conf,
    )
    selectable = [
        r["key"]
        for r in clean_review["report"]["items"]
        if r["render_disposition"] == "REUSE"
    ]
    approval = approve_design(clean_review, clean_review["draft"], selectable)
    artifact = build_artifact(
        analysis,
        {"target_vdom": "root"},
        "src-fg-3",
        approval,
        target=clean_target,
        target_source_text=clean_conf,
    )
    assert artifact["deployment_available"] is False
    assert "config firewall policy" not in artifact["command_text"]


def test_checkpoint_to_fortigate_cli_migrate(tmp_path):
    src_file = tmp_path / "cp_export.json"
    out_dir = tmp_path / "fg_out"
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
            "fortigate",
            "--format",
            "conf",
            "--output",
            str(out_dir),
        ],
    )
    assert result.exit_code == 0, result.output
    out_file = out_dir / "fortigate_config.conf"
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "config firewall address" in content
    assert "config firewall policy" not in content


def test_active_dnat_blocks_incomplete_nat_and_dependent_policy_export():
    from fwmigrate.conversion.checkpoint_to_fortigate.plan_dependencies import dispositions

    bundle = _cp_bundle()
    for response in bundle["responses"]:
        if response["command"] == "show-nat-rulebase":
            response["data"]["rulebase"][1]["enabled"] = True
    analysis = _analyze(bundle)
    plan = CheckPointToFortiGatePlanner().plan(analysis.config, analysis.derived, CPFGMigrationOptions())
    states = dispositions(plan)
    nat_rows = [row for row in plan.items if row.family in {"nat", "vip"}]
    assert nat_rows and all(states[row.key] == "BLOCK" for row in nat_rows)
    assert any("DNAT_POLICY_AND_INGRESS_EQUIVALENCE_UNVERIFIED" in row.blockers for row in nat_rows)
    assert all(states[row.key] == "BLOCK" for row in plan.items if row.family == "policy")


def test_unknown_nat_method_blocks_instead_of_assuming_static():
    from fwmigrate.conversion.checkpoint_to_fortigate.plan_dependencies import dispositions

    bundle = _cp_bundle()
    for response in bundle["responses"]:
        if response["command"] == "show-nat-rulebase":
            response["data"]["rulebase"][0]["method"] = "unknown"
    analysis = _analyze(bundle)
    plan = CheckPointToFortiGatePlanner().plan(analysis.config, analysis.derived, CPFGMigrationOptions())
    states = dispositions(plan)
    assert any("NAT_METHOD_UNSUPPORTED" in row.blockers for row in plan.items)
    assert all(states[row.key] == "BLOCK" for row in plan.items if row.family == "policy")
