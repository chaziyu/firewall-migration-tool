from io import BytesIO
import json
from types import SimpleNamespace
from uuid import UUID

from openpyxl import load_workbook

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.export.excel import export_ftd_excel
from fwmigrate.vendors.cisco_ftd.fmc.backup.intrusion_rule_evidence import (
    add_layer_rule_candidates, intrusion_rule_state_rows, layer_reference_evidence, policy_layer_evidence,
    rule_state_evidence,
)
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.fmc.backup.device_crosswalk import (
    device_ownership_crosswalk, revision_policy_candidates,
)
from fwmigrate.vendors.cisco_ftd.web_report.backup_evidence import _backup_detail_rows


def uid(n):
    return str(UUID(int=n))


def test_policy_layer_references_preserve_order_and_scoped_candidates():
    records = [
        ("policies", uid(1), "IntrusionPolicy", {"uuid": uid(1), "name": "Policy", "domainUuid": uid(9),
          "PDL_uuid": uid(2), "PDLRef": {"uuid": uid(2), "revision": "7"},
          "layers": [uid(3), "invalid", uid(4), uid(5)]}),
        ("objects", uid(2), "IntrusionPDL", {"uuid": uid(2), "name": "PDL", "domainUuid": uid(9)}),
        ("objects", uid(3), "IntrusionLayer", {"uuid": uid(3), "name": "Layer", "domainUuid": uid(9)}),
        ("objects", uid(4), "IntrusionLayer", {"uuid": uid(4), "name": "Other", "domainUuid": uid(8)}),
    ]
    config = map_deployment(records, "1", "2")
    evidence = config.intrusion_policies[0].raw_extra["native_layer_references"]
    assert evidence["pdl_ref"]["revision"] == "7"
    assert evidence["pdl_uuid_match"]["status"] == "ID_CANDIDATE"
    assert [e["position"] for e in evidence["layers"]["entries"]] == [1, 3, 4]
    assert [e["uuid_match"]["status"] for e in evidence["layers"]["entries"]] == [
        "ID_CANDIDATE", "NOT_OBSERVED", "NOT_OBSERVED"]
    assert evidence["layers"]["unverified_count"] == 1
    assert policy_layer_evidence({"PDLRef": {"uuid": "bad", "revision": "secret"}}) == {}
    outcomes = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert outcomes["IntrusionPolicy.PDLRef"] == "Partial"


def test_rule_states_keep_native_codes_and_reject_unverified_shapes():
    configs = {
        uid(1): {"uuid": uid(1), "state": 2, "layer_status": 1, "noalert": 0, "state_source_id": uid(9)},
        uid(2): {"uuid": uid(3), "state": 1},
        uid(4): {"uuid": uid(4), "state": True},
    }
    layer = rule_state_evidence("IntrusionLayer", configs)
    pdl = rule_state_evidence("IntrusionPDL", configs)
    assert layer == {"observed_count": 3, "valid_state_count": 1, "state_code_counts": {"2": 1},
                     "unverified_count": 2}
    assert pdl["entries"] == [{"rule_uuid": uid(1), "state": 2, "layer_status": 1,
                               "noalert": 0, "state_source_id": uid(9)}]
    assert layer_reference_evidence({uid(1): {"uuid": uid(2)}})["unverified_count"] == 1


def test_layer_candidates_are_scoped_and_never_infer_inheritance():
    rules = {uid(1): {"uuid": uid(1), "state": 2, "state_source_id": uid(11)},
             uid(2): {"uuid": uid(2), "state": 1},
             uid(3): {"uuid": uid(3), "state": 0},
             uid(4): {"uuid": uid(4), "state": 1}}
    pdl = {"uuid": uid(10), "name": "PDL", "domainUuid": uid(20), "rule_configs": rules,
           "layer_info": {uid(11): {"uuid": uid(11), "revision": "7"}}}
    layers = [
        {"uuid": uid(11), "name": "Layer", "domainUuid": uid(20), "rule_configs": {
            uid(1): {"uuid": uid(1), "state": 2}, uid(2): {"uuid": uid(2), "state": 2},
            uid(3): {"uuid": uid(3), "state": 0}}},
        {"uuid": uid(12), "name": "Other", "domainUuid": uid(20),
         "rule_configs": {uid(1): {"uuid": uid(1), "state": 1}, uid(3): {"uuid": uid(3), "state": 1}}},
        {"uuid": uid(13), "name": "Other domain", "domainUuid": uid(21),
         "rule_configs": {uid(4): {"uuid": uid(4), "state": 1}}},
    ]
    config = map_deployment([("objects", uid(10), "IntrusionPDL", pdl)], "1", "2")
    add_layer_rule_candidates(config, (("objects", x["uuid"], "IntrusionLayer", x) for x in layers))
    rows = list(intrusion_rule_state_rows(config))
    assert [row[8] for row in rows] == ["SAME_CODE", "DIFFERENT_CODE", "AMBIGUOUS", "NOT_OBSERVED"]
    assert rows[0][9:12] == (uid(11), 2, 1)
    assert rows[2][9:12] == (None, None, 2)
    assert len(json.loads(rows[2][12])) == 2
    assert rows[0][13:] == ("REFERENCE_MATCH", "7", "STATE_SOURCE_AND_RULE_UUID", 1)
    assert rows[1][13:] == ("SOURCE_UNAVAILABLE", None, "RULE_UUID_ONLY", None)
    preview = _backup_detail_rows(config, "inspection_settings")
    assert "entries" not in preview[0]["details"]["rule_states"]
    result = SimpleNamespace(config=config, derived=build_ftd_derived_views(config),
                             validation=SimpleNamespace(issues=[]))
    output = BytesIO()
    export_ftd_excel(result, output)
    output.seek(0)
    book = load_workbook(output, read_only=True, data_only=True)
    try:
        assert list(book["Intrusion Rule States"].iter_rows(min_row=4, max_col=17, values_only=True)) == rows
        native = next(row for row in book["Native Sources"].iter_rows(min_row=4, values_only=True)
                      if row[2] == uid(10))
        assert "entries" not in json.loads(native[5])["rule_states"]
    finally:
        book.close()


def test_layer_row_uuid_can_be_undashed_and_payload_has_no_uuid():
    pdl = {"name": "PDL", "rule_configs": {uid(1): {
        "uuid": uid(1), "state": 2, "state_source_id": uid(11)}},
        "layer_info": {uid(11): {"uuid": uid(11), "revision": "3"}}}
    layer = {"name": "Layer", "rule_configs": {uid(1): {"uuid": uid(1), "state": 1}}}
    config = map_deployment(
        [("objects", UUID(int=10).hex, "IntrusionPDL", pdl)], "1", "2",
        intrusion_layer_rows=[("objects", UUID(int=11).hex, "IntrusionLayer", layer)],
    )
    row, = intrusion_rule_state_rows(config)
    assert row[8:12] == ("DIFFERENT_CODE", uid(11), 1, 1)
    assert row[13:] == ("REFERENCE_MATCH", "3", "STATE_SOURCE_AND_RULE_UUID", 0)
    assert config.native_resources[0].raw_extra["layer_references"]["entries"][0]["uuid_match"]["status"] == "ID_CANDIDATE"


def test_revision_device_policy_candidates_preserve_unknown_and_duplicate_ids():
    config = map_deployment([
        ("policies", uid(1), "FirewallPolicy", {"name": "Policy"}),
        ("policies", uid(2), "FirewallPolicy", {"name": "First"}),
        ("policies", uid(2), "FirewallPolicy", {"name": "Second"}),
    ], "1", "2")
    evidence = {"maps": {"DEVICE_POLICY_MAP": {"candidate_encoding": "network"}},
                "links": [{"device_uuid": uid(10), "policy_uuid": uid(n)} for n in (1, 1, 2, 3)]}
    candidates = revision_policy_candidates(config, evidence)
    assert [row["status"] for row in candidates[uid(10)]] == [
        "POLICY_ID_CANDIDATE", "AMBIGUOUS_POLICY_ID", "POLICY_NOT_OBSERVED"]
    assert candidates[uid(10)][0]["map_row_count"] == 2
    assert all(row["deployment_verified"] is False for row in candidates[uid(10)])
    ownership = device_ownership_crosswalk({}, {}, [], candidates)
    assert ownership[0]["revision_policy_candidates"] == candidates[uid(10)]
    evidence["maps"]["DEVICE_POLICY_MAP"]["candidate_encoding"] = None
    assert revision_policy_candidates(config, evidence) == {}
