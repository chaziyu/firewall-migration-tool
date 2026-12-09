from __future__ import annotations

import json
import io
import re

from fwmigrate.collection import CollectedSource, CollectionPart, CollectionStatus
from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot
from fwmigrate.source_reporting import source_reporters
from fwmigrate.web import create_app


ASA = """hostname asa-edge
username admin password 0 TEST_LOCAL_PASSWORD
enable secret 5 TEST_ENABLE_SECRET
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.2 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
object network APP_HOST
 host 10.0.0.50
 nat (inside,outside) static 198.51.100.50
access-list EDGE line 10 extended permit tcp any object APP_HOST eq 443
access-list EDGE line 20 extended deny ip any any
access-group EDGE in interface outside
route outside 0.0.0.0 0.0.0.0 198.51.100.1 1
"""


def _single_snapshot(source=ASA):
    return make_snapshot(CollectedSource(
        "cisco_asa", source, "live-asa.cfg", "ssh", CollectionStatus.SUCCESS,
        {"multi_context": False}, (CollectionPart("running-config", "SUCCESS", True, 1),),
    ))


def test_single_snapshot_round_trip_and_legacy_coverage_stays_readable_partial():
    snapshot = _single_snapshot()
    restored = parse_snapshot(json.dumps(snapshot).encode())
    assert restored.status is CollectionStatus.SUCCESS
    assert "[REDACTED]" in restored.source_text
    legacy = dict(snapshot)
    legacy["metadata"] = {"multi_context": False}
    parsed = parse_snapshot(json.dumps(legacy).encode())
    assert parsed.status is CollectionStatus.SUCCESS
    incomplete_legacy = dict(snapshot)
    incomplete_legacy.pop("metadata")
    parsed_incomplete = parse_snapshot(json.dumps(incomplete_legacy).encode())
    assert parsed_incomplete.status is CollectionStatus.PARTIAL
    assert any(part.failure_reason == "ASA_MODE_UNKNOWN" for part in parsed_incomplete.parts)


def test_multiple_snapshot_reconciles_context_names_parts_and_transcript_sections():
    text = """changeto system
ASA Version 9.18
mode multiple
admin-context admin
context admin
  allocate-interface GigabitEthernet0/0
context blue
  allocate-interface GigabitEthernet0/1
! fwmigrate-context-inventory: admin
! fwmigrate-context-inventory: blue
changeto context admin
hostname asa-admin
object network SHARED
 host 10.0.0.1
access-list EDGE line 10 extended permit ip any any
nat (inside,outside) source static A A
changeto context blue
hostname asa-blue
object network SHARED
 host 10.1.0.1
access-list EDGE line 20 extended deny ip any any
nat (inside,outside) source dynamic B interface
"""
    parts = (
        CollectionPart("contexts", "SUCCESS", True, 2),
        CollectionPart("system/running-config", "SUCCESS", True, 1),
        CollectionPart("context/admin/running-config", "SUCCESS", True, 1),
        CollectionPart("context/blue/running-config", "SUCCESS", True, 1),
    )
    source = CollectedSource("cisco_asa", text, "multi.cfg", "ssh", CollectionStatus.SUCCESS,
                             {"multi_context": True}, parts)
    snapshot = make_snapshot(source)
    restored = parse_snapshot(json.dumps(snapshot).encode())
    assert restored.status is CollectionStatus.SUCCESS
    assert restored.source_text.index("EDGE line 10") < restored.source_text.index("EDGE line 20")
    assert restored.source_text.index("source static") < restored.source_text.index("source dynamic")
    reporter = source_reporters.get("cisco_asa")
    manual_analysis = reporter.analyze_source(text)
    live_analysis = reporter.analyze_source(restored.source_text)
    assert manual_analysis.config.model_dump() == live_analysis.config.model_dump()
    assert manual_analysis.derived == live_analysis.derived
    assert reporter.build_preview(manual_analysis) == reporter.build_preview(live_analysis)
    assert "allocate-interface GigabitEthernet0/0" in restored.source_text
    assert [entry.name for entry in live_analysis.config.network_objects].count("SHARED") == 2

    duplicated = text.replace("! fwmigrate-context-inventory: blue\n", "! fwmigrate-context-inventory: blue\n! fwmigrate-context-inventory: blue\n")
    invalid = make_snapshot(CollectedSource("cisco_asa", duplicated, "multi.cfg", "ssh", CollectionStatus.SUCCESS,
                                            {"multi_context": True}, parts))
    assert invalid["status"] == "PARTIAL"


def _without_generated_ids(value):
    if isinstance(value, dict):
        return {key: _without_generated_ids(item) for key, item in value.items()
                if key not in {"source_digest", "candidate_sha256", "deployable_sha256", "draft", "approval"}}
    if isinstance(value, list):
        return [_without_generated_ids(item) for item in value]
    if isinstance(value, str):
        return re.sub(r"(?:asa|src|source)[-_][a-f0-9]{8,}", "GENERATED_ID", value, flags=re.I)
    return value


def test_manual_and_live_snapshot_report_and_conversion_routes_match():
    reporter = source_reporters.get("cisco_asa")
    manual_analysis = reporter.analyze_source(ASA)
    live_analysis = reporter.analyze_source(_single_snapshot()["source_text"])
    assert manual_analysis.config.model_dump() == live_analysis.config.model_dump()
    assert manual_analysis.derived == live_analysis.derived
    assert reporter.build_preview(manual_analysis) == reporter.build_preview(live_analysis)

    snapshot = _single_snapshot()
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    manual = {"vendor": "cisco_asa", "source_text": ASA, "source_name": "asa.cfg"}
    live = snapshot
    live_with_metadata = dict(snapshot)
    live_with_metadata["metadata"] = {"multi_context": False, "software_version": "9.18(4)",
                                      "platform": "ASA5516", "firewall_mode": "Routed",
                                      "failover_state": "Primary: Active; Secondary: Standby"}
    routes = (
        ("/api/migration/cisco_asa_to_fortigate/review", {}),
        ("/api/migration/cisco_asa_to_palo_alto/review", {}),
    )
    for route, options in routes:
        responses = [client.post(route, json={"source": source, "options": options})
                     for source in (manual, live, live_with_metadata)]
        assert all(response.status_code == 200 for response in responses), [response.get_json() for response in responses]
        assert _without_generated_ids(responses[0].get_json()) == _without_generated_ids(responses[1].get_json())
        assert _without_generated_ids(responses[1].get_json()) == _without_generated_ids(responses[2].get_json())

    for route, options in (("/api/migration/cisco_asa_to_fortigate/command-preview", {}),
                           ("/api/migration/cisco_asa_to_palo_alto/command-preview", {})):
        responses = [client.post(route, json={"source": source, "options": options})
                     for source in (manual, live, live_with_metadata)]
        assert all(response.status_code == 200 for response in responses), [response.get_json() for response in responses]
        assert _without_generated_ids(responses[0].get_json()) == _without_generated_ids(responses[1].get_json())
        assert _without_generated_ids(responses[1].get_json()) == _without_generated_ids(responses[2].get_json())

    ftd_source = """hostname asa-web-01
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
 nat (inside,outside) static 198.51.100.50
object service APP_8443
 service tcp destination eq 8443
access-list OUTSIDE_IN extended permit object APP_8443 any object WEB_SRV
access-group OUTSIDE_IN in interface outside
route outside 0.0.0.0 0.0.0.0 198.51.100.1 1
"""
    ftd_options = {"manager_target": "192.0.2.10", "domain_id": "e276abec-e0f2-11e3-8169-6d9ed49b625f",
                   "domain_name": "Global", "policy_name": "WEB_ACP", "nat_policy_name": "WEB_NAT", "target_mode": "new"}
    ftd_snapshot = _single_snapshot(ftd_source)
    ftd_metadata_snapshot = dict(ftd_snapshot)
    ftd_metadata_snapshot["metadata"] = {"multi_context": False, "software_version": "9.18(4)",
                                         "platform": "ASA5516", "firewall_mode": "Routed"}
    responses = [client.post("/api/migration/cisco_asa_to_cisco_ftd/requirements",
                             json={"source": source, "options": ftd_options})
                 for source in ({"vendor": "cisco_asa", "source_text": ftd_source, "source_name": "asa.cfg"},
                                ftd_snapshot, ftd_metadata_snapshot)]
    assert all(response.status_code == 200 for response in responses), [response.get_json() for response in responses]
    assert _without_generated_ids(responses[0].get_json()) == _without_generated_ids(responses[1].get_json())
    assert _without_generated_ids(responses[1].get_json()) == _without_generated_ids(responses[2].get_json())

    prep = [client.post("/api/migration/cisco_asa_to_cisco_ftd/design/prepare",
                        json={"source": source, "options": ftd_options})
            for source in ({"vendor": "cisco_asa", "source_text": ftd_source, "source_name": "asa.cfg"},
                           ftd_snapshot, ftd_metadata_snapshot)]
    assert all(response.status_code == 200 for response in prep), [response.get_json() for response in prep]
    assert _without_generated_ids(prep[0].get_json()) == _without_generated_ids(prep[1].get_json())
    assert _without_generated_ids(prep[1].get_json()) == _without_generated_ids(prep[2].get_json())
    approvals = []
    sources = ({"vendor": "cisco_asa", "source_text": ftd_source, "source_name": "asa.cfg"},
               ftd_snapshot, ftd_metadata_snapshot)
    for source, response in zip(sources, prep):
        report = response.get_json()["report"]
        selected = [row["key"] for row in report["items"]
                    if row["render_disposition"] in {"CREATE", "REUSE"} and not row["blockers"]]
        approved = client.post("/api/migration/cisco_asa_to_cisco_ftd/design/approve",
                               json={"source": source, "options": ftd_options,
                                     "draft": response.get_json()["draft"], "selected_items": selected})
        assert approved.status_code == 200, approved.get_json()
        approvals.append(approved.get_json()["approval"])
    artifacts = []
    for source, approval in zip(sources, approvals):
        built = client.post("/api/migration/cisco_asa_to_cisco_ftd/build",
                            json={"source": source, "options": ftd_options, "approval": approval})
        assert built.status_code == 200, built.get_json()
        artifacts.append(built.get_json()["artifact"])
    assert _without_generated_ids(artifacts[0]["files"]) == _without_generated_ids(artifacts[1]["files"])
    assert _without_generated_ids(artifacts[1]["files"]) == _without_generated_ids(artifacts[2]["files"])


def test_asa_credentials_are_absent_from_snapshot_preview_and_excel():
    snapshot = _single_snapshot()
    encoded = json.dumps(snapshot)
    assert "TEST_LOCAL_PASSWORD" not in encoded and "TEST_ENABLE_SECRET" not in encoded
    reporter = source_reporters.get("cisco_asa")
    analysis = reporter.analyze_source(snapshot["source_text"])
    preview = json.dumps(reporter.build_preview(analysis))
    workbook = io.BytesIO()
    reporter.export_excel(analysis, workbook)
    assert "TEST_LOCAL_PASSWORD" not in preview and "TEST_ENABLE_SECRET" not in preview
    assert b"TEST_LOCAL_PASSWORD" not in workbook.getvalue()
    assert b"TEST_ENABLE_SECRET" not in workbook.getvalue()
