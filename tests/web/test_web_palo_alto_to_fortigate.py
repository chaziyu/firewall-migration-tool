from copy import deepcopy
import hashlib
import io
import json
import zipfile

import pytest
from click.testing import CliRunner

import fwmigrate.main as migration_cli
from pathlib import Path

from fwmigrate.conversion.workflow_registry import MigrationWorkflowRegistration, MigrationWorkflowRegistry
from fwmigrate.main import cli
from fwmigrate.vendors.palo_alto.source_model import pan_scope_identity
from fwmigrate.web import create_app


PREFIX = "/api/migration/palo_alto_to_fortigate"
SOURCE = (Path(__file__).parents[1] / "fixtures" / "palo_alto" / "fortigate_conversion.xml").read_text(encoding="utf-8")


def _mapping_options(analysis):
    from fwmigrate.conversion.palo_alto_to_fortigate.planning.source_scope import identity

    scope = next(s for s in analysis.config.scopes if s.kind == "vsys")
    return {
        "source_scope": pan_scope_identity(scope),
        "vdom": "root",
        "interfaces": {"ethernet1/1": "port1", "ethernet1/2": "port2"},
        "zones": {"trust": "inside", "untrust": "outside"},
        "profile": {"fortios_version": "7.4.6", "operating_mode": "nat", "ngfw_mode": "profile-based", "nat_mode": "central", "vdom_mode": "single", "ports": ["port1", "port2"]},
        "policy_settings": {identity(analysis.config.security_rules[0], "policy"): {"schedule": "always"}},
    }


@pytest.fixture
def setup_reverse():
    from fwmigrate.source_reporting import source_reporters

    analysis = source_reporters.get("palo_alto").analyze_source(SOURCE)
    client = create_app({"TESTING": True, "WEB_MODE": "local", "API_RATE_LIMIT_PER_MINUTE": 10000}).test_client()
    return client, {"source": {"vendor": "palo_alto", "source_text": SOURCE}, "options": _mapping_options(analysis)}


def approved_artifact(client, payload):
    response = client.post(PREFIX + "/design/prepare", json=payload)
    assert response.status_code == 200, response.get_json()
    draft = response.get_json()["draft"]
    selected = [r["key"] for r in draft["configuration"] if r["family"] == "policy"]
    response = client.post(PREFIX + "/design/approve", json={**payload, "draft": draft, "selected_items": selected})
    assert response.status_code == 200, response.get_json()
    approval = response.get_json()["approval"]
    response = client.post(PREFIX + "/build", json={**payload, "approval": approval})
    assert response.status_code == 200, response.get_json()
    return response.get_json()["artifact"], approval


def test_web_approval_preview_download_bundle_share_exact_bytes(setup_reverse):
    client, payload = setup_reverse
    artifact, _ = approved_artifact(client, payload)
    preview = client.post(PREFIX + "/command-preview", json={"artifact": artifact})
    commands = client.post(PREFIX + "/commands", json={"artifact": artifact})
    bundle = client.post(PREFIX + "/bundle", json={"artifact": artifact, "source": payload["source"]})
    assert preview.status_code == commands.status_code == bundle.status_code == 200
    assert "attachment" in commands.headers["Content-Disposition"]
    assert "fortigate_config.conf" in commands.headers["Content-Disposition"]
    assert preview.get_json()["text"].encode() == commands.data
    assert hashlib.sha256(commands.data).hexdigest() == artifact["command_sha256"]
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        assert set(archive.namelist()) == {"fortigate_config.conf", "source_inventory.xlsx"}
        assert archive.read("fortigate_config.conf") == commands.data
        assert archive.read("source_inventory.xlsx").startswith(b"PK")


def test_proposal_first_api_approval_bundle_and_cli_use_one_resolved_design(setup_reverse, tmp_path):
    import yaml

    client, payload = setup_reverse
    payload["options"] = {}
    review_response = client.post(PREFIX + "/design/prepare", json=payload)
    assert review_response.status_code == 200
    review = review_response.get_json()
    assert review["resolved_options"]["vdom"] == "root"
    assert review["resolved_options"]["zones"] == {"trust": "trust", "untrust": "untrust"}
    assert review["resolved_options"]["interfaces"] == {"ethernet1/1": "port1", "ethernet1/2": "port2"}
    assert any(row["key"] == "profile:ports" and row["evidence_source"] == "ASSUMED_LAYOUT" for row in review["proposals"])
    assert review["effective_values"][0]["field"] == "schedule"
    assert review["draft"]["context"]["requested_options"]["interfaces"] == {}
    assert all(row["review_state"] == "PENDING" for row in review["proposals"])
    artifact, _ = approved_artifact(client, payload)
    assert "config firewall policy" in artifact["commands"]
    assert artifact["report"]["target_proposals"] == review["proposals"]
    command_bytes = client.post(PREFIX + "/commands", json={"artifact": artifact}).data
    preview = client.post(PREFIX + "/command-preview", json={"artifact": artifact}).get_json()
    assert preview["text"].encode() == command_bytes
    response = client.post(PREFIX + "/bundle", json={"artifact": artifact, "source": payload["source"]})
    assert response.status_code == 200
    with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
        assert set(archive.namelist()) == {"fortigate_config.conf", "source_inventory.xlsx"}
        assert archive.read("fortigate_config.conf") == command_bytes
    assert artifact["report"]["effective_values"] == review["effective_values"]
    mapping_text = yaml.safe_dump(review["resolved_options"], sort_keys=False)
    source, mapping, output = tmp_path / "panos.xml", tmp_path / "mapping.yaml", tmp_path / "output"
    source.write_text(SOURCE, encoding="utf-8")
    mapping.write_text(mapping_text, encoding="utf-8")
    result = CliRunner().invoke(cli, ["migrate", "-i", str(source), "-o", str(output), "--source-vendor", "palo_alto", "--target-vendor", "fortigate", "--format", "cli", "--zone-map", str(mapping)])
    assert result.exit_code == 0, result.output
    assert (output / "fortigate_config.conf").read_bytes() == command_bytes
    exported = client.post(PREFIX + "/decisions/export", json=payload).get_json()["document"]
    assert exported["options"] == review["resolved_options"]
    restored = client.post(PREFIX + "/decisions/import", json={"source": payload["source"], "document": {**exported, "approval": artifact["design_approval"]}}).get_json()
    assert restored["options"] == review["resolved_options"]
    assert "approval" not in restored


def test_client_proposal_labels_cannot_change_server_resolution(setup_reverse):
    client, payload = setup_reverse
    payload["options"] = {"profile": {"ports": ["port1", "port2"]}}
    payload["resolved_options"] = {"vdom": "forged"}
    payload["effective_values"] = [{"field": "disabled", "value": "no", "origin": "AUTO"}]
    review = client.post(PREFIX + "/design/prepare", json=payload).get_json()
    assert review["resolved_options"]["vdom"] == "root"
    assert all(row["field"] != "disabled" for row in review["effective_values"])


@pytest.mark.parametrize("change", ["unsigned", "options", "source", "expired", "cross_pair", "items"])
def test_web_build_rejects_forged_stale_or_wrong_pair_approval(setup_reverse, change):
    client, payload = setup_reverse
    _, approval = approved_artifact(client, payload)
    payload = deepcopy(payload)
    if change == "unsigned":
        approval = {}
    elif change == "options":
        payload["options"]["interfaces"]["ethernet1/1"] = "port3"
    elif change == "source":
        payload["source"]["source_text"] = SOURCE.replace("10.0.0.0/24", "10.1.0.0/24")
    else:
        if change == "expired":
            approval["expires_at"] = 0
        elif change == "cross_pair":
            approval["envelope_type"] = "pan_design_approval"
        else:
            approval["configuration"] = {}
    response = client.post(PREFIX + "/build", json={**payload, "approval": approval})
    assert response.status_code == 400
    assert "artifact" not in response.get_json()


def test_web_never_accepts_client_commands_or_unapproved_artifacts(setup_reverse):
    client, payload = setup_reverse
    assert client.post(PREFIX + "/build", json={**payload, "commands": ["config firewall policy"]}).status_code == 400
    artifact, _ = approved_artifact(client, payload)
    artifact["commands"].append("end")
    assert client.post(PREFIX + "/commands", json={"artifact": artifact}).status_code == 400


@pytest.mark.parametrize("endpoint", ["/api/deploy", "/api/inspect-candidate", "/api/validate-candidate", "/api/commit"])
def test_reverse_artifact_never_reaches_removed_deployment_routes(setup_reverse, endpoint):
    client, payload = setup_reverse
    artifact, _ = approved_artifact(client, payload)
    response = client.post(endpoint, json={"artifact": artifact, "host": "fw", "port": 22, "username": "admin", "password": "secret", "deployment_session_id": "forged"})
    assert response.status_code == 404


def test_mapping_import_requires_pair_and_source_and_drops_approval(setup_reverse):
    client, payload = setup_reverse
    document = client.post(PREFIX + "/decisions/export", json=payload).get_json()["document"]
    document["design_approval"] = {"signature": "forged"}
    imported = client.post(PREFIX + "/decisions/import", json={**payload, "document": document})
    assert imported.status_code == 200
    assert "approval" not in imported.get_json()
    document["target_vendor"] = "palo_alto"
    assert client.post(PREFIX + "/decisions/import", json={**payload, "document": document}).status_code == 400


def test_target_context_change_revokes_approval(setup_reverse):
    client, payload = setup_reverse
    _, approval = approved_artifact(client, payload)
    changed = {**payload, "target_source": {"vendor": "fortigate", "source_text": "config firewall address\nend\n"}, "approval": approval}
    assert client.post(PREFIX + "/build", json=changed).status_code == 400


def test_reverse_cli_exports_same_native_format_and_report(setup_reverse, tmp_path):
    _, payload = setup_reverse
    source, mapping, output = tmp_path / "source.xml", tmp_path / "mapping.yaml", tmp_path / "output"
    source.write_text(SOURCE, encoding="utf-8")
    mapping.write_text(json.dumps(payload["options"]), encoding="utf-8")
    result = CliRunner().invoke(cli, ["migrate", "-i", str(source), "-o", str(output), "--source-vendor", "palo_alto", "--target-vendor", "fortigate", "--format", "cli", "--zone-map", str(mapping)])
    assert result.exit_code == 0, result.output
    commands = (output / "fortigate_config.conf").read_bytes()
    assert b"config firewall policy" in commands
    assert json.loads((output / "migration_report.json").read_text())["command_sha256"] == hashlib.sha256(commands).hexdigest()


def test_new_pair_cli_dispatches_to_pair_owned_application(tmp_path, monkeypatch):
    source, output = tmp_path / "source.conf", tmp_path / "output"
    source.write_text("config firewall address\nend\n", encoding="utf-8")
    received = {}

    def export(**kwargs):
        received.update(kwargs)

    workflows = MigrationWorkflowRegistry()
    workflows.register(MigrationWorkflowRegistration(
        pair_id="fortigate_to_juniper_srx",
        source_vendor="fortigate",
        target_vendor="juniper_srx",
        display_name="FortiGate to Juniper SRX",
        api_prefix="/api/migration/fortigate_to_juniper_srx",
        supported_formats=("set",),
        export_available=True,
        destination_aware_available=False,
        deployment_available=False,
        cli_application=export,
    ))
    monkeypatch.setattr(migration_cli, "migration_workflows", workflows)

    result = CliRunner().invoke(cli, [
        "migrate", "-i", str(source), "-o", str(output),
        "--source-vendor", "FortiGate", "--target-vendor", "Juniper_SRX",
    ])

    assert result.exit_code == 0, result.output
    assert received == {
        "input_path": str(source),
        "output_path": str(output),
        "format": "set",
        "mapping_path": None,
        "target_config_path": None,
    }


@pytest.mark.parametrize("option", ["--target-device", "--target-intent", "--automation-mode"])
def test_new_pair_cli_rejects_explicit_pan_only_options(option, tmp_path, monkeypatch):
    source = tmp_path / "source.conf"
    source.write_text("config firewall address\nend\n", encoding="utf-8")
    workflows = MigrationWorkflowRegistry()
    workflows.register(MigrationWorkflowRegistration(
        pair_id="fortigate_to_juniper_srx",
        source_vendor="fortigate",
        target_vendor="juniper_srx",
        display_name="FortiGate to Juniper SRX",
        api_prefix="/api/migration/fortigate_to_juniper_srx",
        supported_formats=("set",),
        export_available=True,
        destination_aware_available=False,
        deployment_available=False,
        cli_application=lambda **_kwargs: pytest.fail("PAN-only option reached pair application"),
    ))
    monkeypatch.setattr(migration_cli, "migration_workflows", workflows)
    args = [
        "migrate", "-i", str(source), "-o", str(tmp_path / "output"),
        "--source-vendor", "fortigate", "--target-vendor", "juniper_srx", option,
    ]
    if option == "--target-device":
        args.append("serial")
    elif option == "--target-intent":
        intent = tmp_path / "intent.yaml"
        intent.write_text("{}", encoding="utf-8")
        args[-1] = str(intent)
        args.insert(-1, option)
    elif option == "--automation-mode":
        args.append("VERIFIED_AND_DERIVED")

    result = CliRunner().invoke(cli, args)

    assert result.exit_code != 0
    assert "PAN-OS-specific" in result.output


def test_invalid_api_payloads_are_rejected_without_server_errors(setup_reverse):
    client, payload = setup_reverse
    for value in (None, [], {**payload, "options": {"interfaces": []}}, {**payload, "options": {"profile": {"password": "do-not-echo"}}}):
        response = client.post(PREFIX + "/design/prepare", json=value)
        assert response.status_code == 400
        assert b"do-not-echo" not in response.data


def test_source_secrets_never_enter_draft_commands_report_or_workbook(setup_reverse):
    from fwmigrate.source_reporting import source_reporters

    client, payload = setup_reverse
    seed = 'fake-password-hash-must-not-export'
    text = SOURCE.replace('<address>', '<local-user-database><user><entry name="operator"><phash>' + seed + '</phash></entry></user></local-user-database><address>', 1)
    analysis = source_reporters.get('palo_alto').analyze_source(text)
    payload = {'source': {'vendor': 'palo_alto', 'source_text': text}, 'options': _mapping_options(analysis)}
    prepared = client.post(PREFIX + '/design/prepare', json=payload)
    assert prepared.status_code == 200
    assert seed.encode() not in prepared.data
    artifact, _ = approved_artifact(client, payload)
    assert seed not in json.dumps(artifact)
    bundle = client.post(PREFIX + '/bundle', json={**payload, 'artifact': artifact})
    assert bundle.status_code == 200
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
        for name in archive.namelist():
            content = archive.read(name)
            if name.endswith('.xlsx'):
                with zipfile.ZipFile(io.BytesIO(content)) as workbook:
                    assert all(seed.encode() not in workbook.read(part) for part in workbook.namelist())
            else:
                assert seed.encode() not in content


def test_unknown_paths_still_convert_valid_objects_and_surface_manual_review_item():
    from dataclasses import replace
    from fwmigrate.conversion.palo_alto_to_fortigate.application import approve_design, build_artifact, build_review
    from fwmigrate.source_reporting import source_reporters

    analysis = source_reporters.get("palo_alto").analyze_source(SOURCE)
    with_unknown = replace(
        analysis,
        config=analysis.config.model_copy(update={"unknown_paths": ["config/devices/entry/custom-unparsed"]}),
    )
    opts = _mapping_options(analysis)
    review = build_review(with_unknown, opts, "digest-unknown")
    items = review["draft"]["configuration"]
    by_family = {}
    for item in items:
        by_family.setdefault(item["family"], []).append(item)
    assert any(i["render_disposition"] == "CREATE" for i in by_family["address"])
    assert any(i["render_disposition"] == "CREATE" for i in by_family["service"])
    assert any(i["render_disposition"] == "CREATE" for i in by_family["policy"])
    unknown_review = [i for i in by_family["manual"] if i["target_name"] == "source_unknown_paths"]
    assert len(unknown_review) == 1
    assert unknown_review[0]["render_disposition"] == "BLOCK"
    assert "unparsed PAN-OS XML path(s)" in unknown_review[0]["blocking_reasons"][0]

    selected = [i["key"] for i in items if i["family"] == "policy"]
    approval = approve_design(review, review["draft"], selected)
    artifact = build_artifact(with_unknown, opts, "digest-unknown", approval)
    assert artifact["report"]["plan_status"] == "PARTIAL"
    assert "config firewall address" in artifact["commands"]
    assert "config firewall policy" in artifact["commands"]


def test_security_policy_with_active_profile_setting_blocks_while_empty_converts(setup_reverse):
    from fwmigrate.conversion.palo_alto_to_fortigate.planning.source_scope import identity
    from fwmigrate.source_reporting import source_reporters

    client, _ = setup_reverse
    followup_rule = (
        '<entry name="allow-followup"><from><member>trust</member></from><to><member>untrust</member></to>'
        '<source><member>clients</member></source><destination><member>any</member></destination>'
        '<source-user><member>any</member></source-user><application><member>any</member></application>'
        '<service><member>web</member></service><category><member>any</member></category>'
        '<action>allow</action><rule-type>universal</rule-type><negate-source>no</negate-source>'
        '<negate-destination>no</negate-destination><disabled>no</disabled><log-start>no</log-start>'
        '<log-end>yes</log-end><profile-setting/></entry>'
    )
    text = SOURCE.replace(
        "<rulebase>",
        '<profile-group><entry name="default-prof"/></profile-group><rulebase>',
        1,
    ).replace(
        "<rules><entry ",
        "<rules>" + followup_rule + "<entry ",
        1,
    ).replace(
        "<log-end>yes</log-end></entry></rules>",
        "<log-end>yes</log-end><profile-setting><group><member>default-prof</member></group></profile-setting></entry></rules>",
        1,
    )
    analysis = source_reporters.get("palo_alto").analyze_source(text)
    opts = _mapping_options(analysis)
    opts["policy_settings"] = {
        identity(rule, "policy"): {"schedule": "always"} for rule in analysis.config.security_rules
    }
    payload = {"source": {"vendor": "palo_alto", "source_text": text}, "options": opts}
    review = client.post(PREFIX + "/design/prepare", json=payload).get_json()
    policies_by_name = {i["source_name"]: i for i in review["draft"]["configuration"] if i["family"] == "policy"}
    assert len(policies_by_name) == 2

    active_policy = next(i for name, i in policies_by_name.items() if name != "allow-followup")
    assert active_policy["render_disposition"] == "BLOCK"
    assert active_policy["coverage_status"] == "BLOCKED"
    assert any("cannot silently disable inspection" in r for r in active_policy["blocking_reasons"])

    empty_policy = policies_by_name["allow-followup"]
    assert empty_policy["render_disposition"] == "CREATE"
    assert empty_policy["coverage_status"] == "CONVERTED"

    # Approving only the verified-empty policy works and never exports the active-profile rule with utm-status disable.
    draft = review["draft"]
    approval = client.post(
        PREFIX + "/design/approve",
        json={**payload, "draft": draft, "selected_items": [empty_policy["key"]]},
    ).get_json()["approval"]
    artifact = client.post(PREFIX + "/build", json={**payload, "approval": approval}).get_json()["artifact"]
    joined = "\n".join(artifact["commands"])
    assert 'set name "allow-followup"' in joined
    assert f'set name "{active_policy["target_name"]}"' not in joined
    assert 'set utm-status "disable"' in joined


def test_extraction_issues_still_block_entire_conversion():
    from dataclasses import replace
    from fwmigrate.conversion.palo_alto_to_fortigate.application import build_review
    from fwmigrate.source_reporting import source_reporters
    from fwmigrate.vendors.palo_alto.model.source import PANExtractionIssue

    analysis = source_reporters.get("palo_alto").analyze_source(SOURCE)
    broken_config = analysis.config.model_copy(
        update={
            "extraction_issues": [
                PANExtractionIssue(
                    source_path="config/devices/entry/vsys/entry/address",
                    source_name="net",
                    source_order=1,
                    exception_type="ValueError",
                    message="Simulated extraction error",
                )
            ]
        }
    )
    broken_analysis = replace(analysis, config=broken_config)
    review = build_review(broken_analysis, _mapping_options(analysis), "deadbeef")
    assert review["report"]["plan_status"] == "PARTIAL"
    assert "Source extraction or topology is incomplete; correct the source before executable conversion." in review["report"]["findings"]
    assert all(
        item["render_disposition"] == "BLOCK"
        for item in review["draft"]["configuration"]
        if item["family"] in {"address", "service", "policy"}
    )


def test_prepare_approve_build_reuse_exact_planning_input(setup_reverse, monkeypatch):
    from fwmigrate.conversion.palo_alto_to_fortigate.planner import PaloAltoToFortiGatePlanner

    client, payload = setup_reverse
    preview = client.post("/api/preview", data={
        "source_vendor": "palo_alto",
        "file": (io.BytesIO(SOURCE.encode()), "panos.xml"),
        "defer_details": "true",
    })
    assert preview.status_code == 200
    evidence = preview.get_json()
    payload = {"source_digest": evidence["source_digest"], "options": payload["options"]}
    if evidence.get("evidence_id"):
        payload["evidence_id"] = evidence["evidence_id"]
    calls = []
    original = PaloAltoToFortiGatePlanner.plan

    def counted(self, *args, **kwargs):
        calls.append(1)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(PaloAltoToFortiGatePlanner, "plan", counted)
    artifact, approval = approved_artifact(client, payload)
    assert len(calls) == 1
    assert artifact["command_count"] > 0
    assert artifact["report"]["approved_design_digest"] == approval["draft_digest"]
    assert client.post(PREFIX + "/commands", json={"artifact": artifact}).status_code == 200
    assert len(calls) == 1
    changed = deepcopy(payload)
    changed["options"]["zones"]["trust"] = "changed-zone"
    assert client.post(PREFIX + "/build", json={**changed, "approval": approval}).status_code == 400
    assert len(calls) == 2
