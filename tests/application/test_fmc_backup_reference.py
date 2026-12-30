import json
import sys
from types import SimpleNamespace

import pytest

from fwmigrate.application.source import fmc_backup_cli
from fwmigrate.application.source.cisco_ftd.fmc.backup.reference import compare_backup_reference, load_reference_bundle
from fwmigrate.collection.contracts import CollectionError
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.rest.adapter import CiscoFMCBundleParser, FMC_BUNDLE_FORMAT

POLICY = "11111111-1111-4111-8111-111111111111"
RULE = "22222222-2222-4222-8222-222222222222"
OBJECT = "33333333-3333-4333-8333-333333333333"
OTHER = "44444444-4444-4444-8444-444444444444"
DOMAIN = "55555555-5555-4555-8555-555555555555"


def archived():
    return map_deployment([
        ("objects", RULE, "FirewallRule", {
            "name": "Private rule", "action": "ALLOW", "disabled": False,
            "sourceNetworks": {"objects": [OBJECT], "literals": []},
            "destNetworks": {"objects": [], "literals": []},
        }),
        ("policies", POLICY, "FirewallPolicy", {"name": "Private policy", "ruleSets": [{"rules": [RULE]}]}),
    ], "1", "2")


def bundle():
    return {
        "format": FMC_BUNDLE_FORMAT, "domain": {"id": DOMAIN},
        "access_policies": [{"id": POLICY, "name": "Private policy", "rules": [{
            "id": RULE, "name": "Private rule", "action": "allow", "enabled": True,
            "sourceNetworks": {"objects": [{"id": OBJECT}], "literals": []},
            "destinationNetworks": {"objects": [], "literals": []},
        }]}],
    }


def parsed(payload):
    return CiscoFMCBundleParser("", payload=payload).parse_source()


def test_compare_explicit_fields_without_disclosing_values():
    result = compare_backup_reference(archived(), parsed(bundle()))
    assert result["status"] == "COMPARISON_ONLY"
    assert result["semantic_acceptance"] == "NOT_VERIFIED"
    assert result["rule_ids"]["DOMAIN_UNVERIFIED"] == 1
    for field in ("action", "enabled", "source_networks", "destination_networks"):
        assert result["fields"][field] == {"SAME_PROJECTION": 1}
    assert result["fields"]["source_zones"] == {"NOT_COMPARABLE": 1}
    assert all(value not in json.dumps(result) for value in (POLICY, RULE, OBJECT, "Private rule"))


def test_differences_missing_and_unrecognized_selectors():
    payload = bundle()
    rule = payload["access_policies"][0]["rules"][0]
    rule.update(action="BLOCK", enabled=False, sourceNetworks={"objects": [{"id": OTHER}]},
                destinationNetworks={"objects": [], "unknownCondition": ["value"]})
    result = compare_backup_reference(archived(), parsed(payload))
    for field in ("action", "enabled", "source_networks"):
        assert result["fields"][field] == {"DIFFERENT_PROJECTION": 1}
    assert result["fields"]["destination_networks"] == {"NOT_COMPARABLE": 1}


def test_duplicate_and_missing_ids_do_not_compare():
    payload = bundle()
    rules = payload["access_policies"][0]["rules"]
    rules.append(dict(rules[0]))
    result = compare_backup_reference(archived(), parsed(payload))
    assert result["rule_ids"]["AMBIGUOUS_ID"] == 1
    assert not result["fields"]["action"]
    rules.clear()
    result = compare_backup_reference(archived(), parsed(payload))
    assert result["rule_ids"]["REFERENCE_NOT_OBSERVED"] == 1


def test_duplicate_policy_ids_are_ambiguous_even_with_disjoint_rules():
    payload = bundle()
    payload["access_policies"].append({"id": POLICY, "rules": [{"id": OTHER}]})
    result = compare_backup_reference(archived(), parsed(payload))
    assert result["rule_ids"]["AMBIGUOUS_ID"] == 1
    assert not result["fields"]["action"]


def test_missing_reference_identities_are_counted():
    payload = bundle()
    payload["access_policies"][0]["rules"].append({"name": "Unidentified"})
    payload["access_policies"].append({"name": "Unidentified policy"})
    result = compare_backup_reference(archived(), parsed(payload))
    assert result["identity_accounting"]["reference"] == {
        "rules_without_uuid": 1, "policies_without_uuid": 1,
    }


def test_domain_mismatch_and_partial_native_selector():
    config = archived()
    rule = config.access_control_policies[0].rules[0]
    rule.domain_id = OTHER
    result = compare_backup_reference(config, parsed(bundle()))
    assert result["rule_ids"]["DOMAIN_MISMATCH"] == 1
    rule.domain_id = DOMAIN
    rule.raw_extra["backup_unverified_condition_fields"] = ["sourceNetworks"]
    result = compare_backup_reference(config, parsed(bundle()))
    assert result["rule_ids"]["DOMAIN_MATCH"] == 1
    assert result["fields"]["source_networks"] == {"NOT_COMPARABLE": 1}


def test_reference_loader_rejects_invalid_and_oversized(tmp_path, monkeypatch):
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle()), encoding="utf-8")
    assert load_reference_bundle(path).access_control_policies[0].source_id == POLICY
    monkeypatch.setattr("fwmigrate.application.source.cisco_ftd.fmc.backup.reference._MAX_BUNDLE_BYTES", 8)
    with pytest.raises(CollectionError, match="oversized"):
        load_reference_bundle(path)
    path.write_text("{", encoding="utf-8")
    with pytest.raises(CollectionError):
        load_reference_bundle(path)


def test_cli_reference_mode(tmp_path, monkeypatch, capsys):
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(bundle()), encoding="utf-8")
    monkeypatch.setattr(fmc_backup_cli, "index_backup", lambda _: object())
    monkeypatch.setattr("fwmigrate.application.source.cisco_ftd.fmc.backup.workflow.analyze_backup_revision",
                        lambda *args, **kwargs: SimpleNamespace(config=archived()))
    monkeypatch.setattr(sys, "argv", ["inspect", "backup.tar", "--device", "1", "--revision", "2",
                                      "--reference-bundle", str(path)])
    assert fmc_backup_cli.main() == 0
    assert json.loads(capsys.readouterr().out)["status"] == "COMPARISON_ONLY"
