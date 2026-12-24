import json
from pathlib import Path

from click.testing import CliRunner

from fwmigrate.conversion.cisco_asa_to_cisco_ftd import ASAFtdMigrationOptions, CiscoASAToCiscoFTDPlanner
from fwmigrate.conversion.cisco_asa_to_cisco_ftd.application import build_review, run_migration_pipeline
from fwmigrate.conversion.cisco_asa_to_cisco_ftd.rendering.fmc import FMCRequestRenderer
from fwmigrate.main import cli
from fwmigrate.source_reporting import source_reporters


DOMAIN_ID = "e276abec-e0f2-11e3-8169-6d9ed49b625f"

SAMPLE_ASA = """\
hostname asa-edge-01
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
 no shutdown
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.0.1 255.255.255.0
 no shutdown
!
object network WEB_SRV
 host 10.10.0.50
 nat (inside,outside) static 198.51.100.50
!
object network LAN_NET
 subnet 10.10.0.0 255.255.255.0
 nat (inside,outside) dynamic interface
!
object network DMZ_RANGE
 range 172.16.10.10 172.16.10.20
!
object-group network INTERNAL_SRCS
 network-object object LAN_NET
 network-object 10.20.0.0 255.255.255.0
!
object service APP_8443
 service tcp destination eq 8443
!
object-group service WEB_PORTS
 service-object tcp destination eq https
 service-object object APP_8443
!
access-list OUTSIDE_IN extended permit object-group WEB_PORTS any object WEB_SRV log
access-list INSIDE_IN extended permit ip object-group INTERNAL_SRCS any
access-list OUTSIDE_IN extended deny ip any any
access-group OUTSIDE_IN in interface outside
access-group INSIDE_IN in interface inside
!
nat (inside,outside) source static LAN_NET LAN_NET destination static DMZ_RANGE DMZ_RANGE
nat (inside,outside) after-auto source dynamic LAN_NET interface
!
route outside 0.0.0.0 0.0.0.0 198.51.100.1 1
"""


def _analyze_asa(text: str):
    return source_reporters.get("cisco_asa").analyze_source(text)


def test_cisco_asa_to_cisco_ftd_objects_acp_and_nat_end_to_end():
    analysis = _analyze_asa(SAMPLE_ASA)
    options = ASAFtdMigrationOptions(
        manager_target="192.0.2.10",
        domain_id=DOMAIN_ID,
        domain_name="Global",
        policy_name="ASA_Edge_ACP",
        nat_policy_name="ASA_Edge_NAT",
        target_mode="new",
    )
    plan = CiscoASAToCiscoFTDPlanner().plan(analysis.config, analysis.derived, options)
    rendered = FMCRequestRenderer().render(plan)

    assert rendered.report["pair_id"] == "cisco_asa_to_cisco_ftd"
    assert rendered.report["deployment_available"] is False
    assert rendered.curl_text is not None
    assert "192.0.2.10" in rendered.curl_text

    ops_spec = json.loads(rendered.operations_text)
    ops = ops_spec["operations"]
    assert ops_spec["operation_count"] == len(ops)
    paths = [op["path"] for op in ops]

    assert f"/api/fmc_config/v1/domain/{DOMAIN_ID}/object/securityzones" in paths
    assert f"/api/fmc_config/v1/domain/{DOMAIN_ID}/object/hosts" in paths
    assert f"/api/fmc_config/v1/domain/{DOMAIN_ID}/object/networks" in paths
    assert f"/api/fmc_config/v1/domain/{DOMAIN_ID}/object/ranges" in paths
    assert f"/api/fmc_config/v1/domain/{DOMAIN_ID}/object/networkgroups" in paths
    assert f"/api/fmc_config/v1/domain/{DOMAIN_ID}/object/protocolportobjects" in paths
    assert f"/api/fmc_config/v1/domain/{DOMAIN_ID}/object/portobjectgroups" in paths
    assert f"/api/fmc_config/v1/domain/{DOMAIN_ID}/policy/accesspolicies" in paths
    assert f"/api/fmc_config/v1/domain/{DOMAIN_ID}/policy/ftdnatpolicies" in paths

    rule_ops = [op for op in ops if op["path"].endswith("/accessrules")]
    assert len(rule_ops) == 3
    assert [op["request_body_template"]["action"] for op in rule_ops] == ["ALLOW", "ALLOW", "BLOCK"]

    auto_nat_ops = [op for op in ops if op["path"].endswith("/autonatrules")]
    manual_nat_ops = [op for op in ops if op["path"].endswith("/manualnatrules")]
    assert len(auto_nat_ops) == 2
    assert len(manual_nat_ops) == 2
    assert manual_nat_ops[0]["request_body_template"]["section"] == "BEFORE_AUTO"
    assert manual_nat_ops[1]["request_body_template"]["section"] == "AFTER_AUTO"


def test_cisco_asa_to_cisco_ftd_fail_closed_cases():
    # 1. Transparent firewall blocks the plan
    transparent = _analyze_asa("firewall transparent\ninterface BVI1\n nameif inside\n ip address 10.0.0.1 255.255.255.0\n")
    plan = CiscoASAToCiscoFTDPlanner().plan(
        transparent.config,
        transparent.derived,
        ASAFtdMigrationOptions(manager_target="192.0.2.10", domain_id=DOMAIN_ID),
    )
    assert any(f.code == "TRANSPARENT_FIREWALL_UNSUPPORTED" and f.blocking for f in plan.findings)
    assert plan.items == ()

    # 2. Multi-context without explicit source_context blocks the plan
    multi = _analyze_asa("mode multiple\ncontext ctx-a\n allocate-interface GigabitEthernet0/0\n")
    plan_multi = CiscoASAToCiscoFTDPlanner().plan(
        multi.config,
        multi.derived,
        ASAFtdMigrationOptions(manager_target="192.0.2.10", domain_id=DOMAIN_ID),
    )
    assert any(f.code == "SOURCE_CONTEXT_REQUIRED" and f.blocking for f in plan_multi.findings)

    # 3. Unsupported objects (FQDN, IPv6), ICMP ACL, egress ACL, inactive NAT are blocked
    unsupported_cfg = """\
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.0.1 255.255.255.0
object network FQDN_OBJ
 fqdn example.com
object network V6_OBJ
 host 2001:db8::1
object network SRC_V4
 host 10.10.0.10
 nat (inside,outside) dynamic interface inactive
access-list EGRESS_ACL extended permit ip any any
access-list IN_ICMP extended permit icmp any any
access-group EGRESS_ACL out interface outside
access-group IN_ICMP in interface inside
route outside 0.0.0.0 0.0.0.0 198.51.100.1 1
"""
    analysis = _analyze_asa(unsupported_cfg)
    _, rendered, _ = run_migration_pipeline(
        analysis,
        {"manager_target": "192.0.2.10", "domain_id": DOMAIN_ID},
    )
    by_name = {row["source_name"]: row for row in rendered.report["items"]}
    assert by_name["FQDN_OBJ"]["render_disposition"] == "BLOCK"
    assert "FQDN_ADDRESS_UNSUPPORTED" in by_name["FQDN_OBJ"]["blockers"]
    assert by_name["V6_OBJ"]["render_disposition"] == "BLOCK"
    assert "IPV6_ADDRESS_UNSUPPORTED" in by_name["V6_OBJ"]["blockers"]
    assert by_name["SRC_V4"]["render_disposition"] in {"CREATE", "REUSE"}
    icmp_rules = [row for row in rendered.report["items"] if "IN_ICMP" in row["source_name"]]
    assert len(icmp_rules) == 1
    assert icmp_rules[0]["render_disposition"] == "BLOCK"
    assert any("EGRESS_ACL" in f["message"] for f in rendered.report["findings"])


def test_cisco_asa_to_cisco_ftd_target_reuse_and_existing_policy_block():
    asa_cfg = """\
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.0.1 255.255.255.0
object network WEB_SRV
 host 10.10.0.50
object network NEW_SRV
 host 10.10.0.60
object service APP_8443
 service tcp destination eq 8443
access-list OUTSIDE_IN extended permit object APP_8443 any object WEB_SRV
access-group OUTSIDE_IN in interface outside
route outside 0.0.0.0 0.0.0.0 198.51.100.1 1
"""
    fmc_bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": DOMAIN_ID, "name": "Global"},
        "collection": {"status": "SUCCESS", "parts": [{"name": "objects", "status": "SUCCESS", "complete": True}]},
        "objects": {
            "hosts": [{"id": "11111111-1111-1111-1111-111111111111", "name": "WEB_SRV", "value": "10.10.0.50", "type": "Host"}],
            "protocolportobjects": [
                {"id": "22222222-2222-2222-2222-222222222222", "name": "APP_8443", "protocol": "TCP", "port": "8443", "type": "ProtocolPortObject"}
            ],
            "securityzones": [
                {"id": "33333333-3333-3333-3333-333333333333", "name": "outside", "interfaceMode": "ROUTED", "type": "SecurityZone"},
                {"id": "44444444-4444-4444-4444-444444444444", "name": "inside", "interfaceMode": "ROUTED", "type": "SecurityZone"},
            ],
        },
        "access_policies": [],
        "nat_policies": [],
    }
    fmc_text = json.dumps(fmc_bundle)
    analysis = _analyze_asa(asa_cfg)
    target = source_reporters.get("cisco_ftd").analyze_source(fmc_text)

    review = build_review(
        analysis,
        {
            "manager_target": "192.0.2.10",
            "domain_id": DOMAIN_ID,
            "domain_name": "Global",
            "target_mode": "existing",
        },
        "src-digest",
        target=target,
        target_source_text=fmc_text,
        target_metadata={
            "context": "Global",
            "version": "7.7.0",
            "mode": "fmc-rest-bundle",
            "complete_families": ["objects", "services", "zones"],
        },
    )
    by_name = {row["source_name"]: row for row in review["report"]["items"]}
    assert by_name["WEB_SRV"]["render_disposition"] == "REUSE"
    assert by_name["NEW_SRV"]["render_disposition"] == "CREATE"
    assert by_name["APP_8443"]["render_disposition"] == "REUSE"
    assert by_name["outside"]["render_disposition"] == "REUSE"
    policy_rules = [row for row in review["report"]["items"] if row["family"] == "policy"]
    assert len(policy_rules) == 1
    assert policy_rules[0]["render_disposition"] == "BLOCK"
    assert "EXISTING_TARGET_POLICY_INSERTION_NOT_PROVEN" in policy_rules[0]["blockers"]


def test_cisco_asa_to_cisco_ftd_cli(tmp_path: Path):
    src_file = tmp_path / "asa.cfg"
    map_file = tmp_path / "map.yaml"
    out_dir = tmp_path / "out"
    src_file.write_text(SAMPLE_ASA, encoding="utf-8")
    map_file.write_text(
        f"manager_target: 192.0.2.10\ndomain_id: {DOMAIN_ID}\npolicy_name: CLI_ACP\nnat_policy_name: CLI_NAT\n",
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        cli,
        [
            "migrate",
            "--source-vendor",
            "cisco_asa",
            "--target-vendor",
            "cisco_ftd",
            "--input",
            str(src_file),
            "--output",
            str(out_dir),
            "--format",
            "json",
            "--zone-map",
            str(map_file),
        ],
    )
    assert result.exit_code == 0, result.output
    assert (out_dir / "cisco_fmc_operations.json").is_file()
    assert (out_dir / "cisco_fmc_bindings.json").is_file()
    assert (out_dir / "cisco_fmc_curl.sh").is_file()
    assert (out_dir / "ftd_application_instructions.txt").is_file()
    assert (out_dir / "migration_report.json").is_file()
    assert (out_dir / "migration_decisions.json").is_file()
