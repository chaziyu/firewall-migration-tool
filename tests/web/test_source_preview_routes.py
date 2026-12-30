import io
import json

from pathlib import Path

import pytest
from openpyxl import load_workbook

from fwmigrate.web import create_app, source_reporters
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.source_reporting.web_report import normalize_web_report
from fwmigrate.web_support.request_source import analyze_request_source
from tests.web.source_reporting_fixtures import FORTIGATE_SOURCE, FORTIGATE_IPV6_POLICY_SOURCE, ALL_VENDOR_SOURCE_CASES, _post

@pytest.mark.parametrize(("vendor", "fixture"), [
    ("fortigate", "example_fortigate.conf"),
    ("palo_alto", "example_palo_alto.xml"),
])
def test_progressive_preview_matches_full_and_restores_expired_source(vendor, fixture):
    source = (Path(__file__).resolve().parents[1] / "fixtures" / fixture).read_bytes()
    client = create_app({"TESTING": True}).test_client()

    def preview(**options):
        response = client.post("/api/preview", data={
            "source_vendor": vendor, "file": (io.BytesIO(source), fixture), **options,
        })
        assert response.status_code == 200
        return response.get_json()

    full, initial = preview(), preview(defer_details="true")
    deferred = initial.pop("deferred_sections")
    restored_client = create_app({"TESTING": True}).test_client()
    for section, count in deferred.items():
        assert initial["sections"][section] == []
        assert count == len(full["sections"][section]) > 0
        request = {"source_vendor": vendor, "source_digest": initial["source_digest"], "section": section}
        response = client.post("/api/preview/section", json=request)
        assert response.status_code == 200
        initial["sections"][section] = response.get_json()["rows"]
        if vendor == "palo_alto" and section == "unresolved_references":
            assert initial["unresolved_references"] == []
            assert response.get_json()["unresolved_references"] == full["unresolved_references"]
            initial["unresolved_references"] = response.get_json()["unresolved_references"]

        assert restored_client.post("/api/preview/section", json=request).status_code == 410
        request.pop("source_digest")
        response = restored_client.post("/api/preview/section", json={**request, "source": initial["source_evidence"]})
        assert response.status_code == 200
        assert response.get_json()["rows"] == initial["sections"][section]
        restored_client = create_app({"TESTING": True}).test_client()
    expected_deferred = {"addresses", "policies", "source_inventory"}
    if vendor == "fortigate":
        expected_deferred.update({"address_groups", "services"})
    if vendor == "palo_alto":
        expected_deferred.add("security_profile_groups")
        if full["sections"]["unresolved_references"]:
            expected_deferred.add("unresolved_references")
        # The compact preview intentionally omits the legacy capped inventory.
        assert initial["records"] == []
        assert initial["records_returned"] == 0
        for key in ("records", "records_returned", "records_truncated"):
            initial[key] = full[key]
        # Non-resolved structured evidence can exist even when there are no
        # legacy UNRESOLVED strings (e.g. an ambiguous resolution).
        if "unresolved_references" not in deferred:
            assert initial["unresolved_references"] == []
            result = client.post("/api/preview/section", json={
                "source_vendor": vendor, "source_digest": initial["source_digest"],
                "section": "unresolved_references",
            })
            assert result.status_code == 200
            assert result.get_json()["unresolved_references"] == full["unresolved_references"]
            initial["unresolved_references"] = result.get_json()["unresolved_references"]
    assert set(deferred) == expected_deferred
    assert initial == full


def test_on_demand_address_analysis_is_paged_and_keeps_unknown_coverage_conservative():
    source = '<config><shared><address>' + ''.join((
        '<entry name="host"><ip-netmask>192.0.2.10</ip-netmask></entry>',
        '<entry name="same-host"><ip-range>192.0.2.10-192.0.2.10</ip-range></entry>',
        '<entry name="network"><ip-netmask>192.0.2.0/24</ip-netmask></entry>',
    )) + '</address></shared></config>'
    client = create_app({'TESTING': True}).test_client()
    base = {'source_vendor': 'palo_alto', 'source': {'vendor': 'palo_alto', 'source_text': source}}

    duplicates = client.post('/api/source-objects/analysis', json={**base, 'analysis_type': 'duplicates'})
    assert duplicates.status_code == 200
    findings = duplicates.get_json()['results']
    assert any(row['duplicate_kind'] == 'equivalent_address_set' for row in findings)

    overlaps = client.post('/api/source-objects/analysis', json={**base, 'analysis_type': 'overlaps', 'limit': 1})
    assert overlaps.status_code == 200
    page = overlaps.get_json()
    assert len(page['results']) == 1 and page['has_more'] is True

    usage = client.post('/api/source-objects/analysis', json={**base, 'analysis_type': 'usage'})
    assert usage.status_code == 200
    assert {row['usage_status'] for row in usage.get_json()['results']} == {'unverified'}

    readiness = client.post('/api/source-objects/analysis', json={**base, 'analysis_type': 'migration_readiness'})
    assert readiness.status_code == 200
    assert {row['migration_readiness'] for row in readiness.get_json()['results']} == {'unverified'}


@pytest.mark.parametrize(("vendor", "fixture"), [
    ("fortigate", "example_fortigate.conf"),
    ("palo_alto", "example_palo_alto.xml"),
])
def test_policy_section_preserves_rows_and_can_restore_source(vendor, fixture):
    source = (Path(__file__).resolve().parents[1] / "fixtures" / fixture).read_bytes()
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/preview", data={
        "source_vendor": vendor, "file": (io.BytesIO(source), fixture),
    })
    assert response.status_code == 200
    full = response.get_json()
    assert full["sections"]["policies"]
    request = {"source_vendor": vendor, "source_digest": full["source_digest"], "section": "policies"}
    section = client.post("/api/preview/section", json=request)
    assert section.status_code == 200
    assert section.get_json()["rows"] == full["sections"]["policies"]
    restored_client = create_app({"TESTING": True}).test_client()
    assert restored_client.post("/api/preview/section", json=request).status_code == 410
    request.pop("source_digest")
    restored = restored_client.post("/api/preview/section", json={**request, "source": full["source_evidence"]})
    assert restored.status_code == 200
    assert restored.get_json()["rows"] == full["sections"]["policies"]


@pytest.mark.parametrize(("vendor", "filename", "source", "expected_deferred"), [
    (
        "cisco_asa",
        "asa_policies.cfg",
        "\n".join((
            "hostname asa-gw",
            "interface GigabitEthernet0/0",
            " nameif outside",
            " security-level 0",
            " ip address 198.51.100.1 255.255.255.0",
            "object network WEB",
            " host 203.0.113.10",
            "access-list OUT_IN extended permit tcp any object WEB eq 443",
            "access-group OUT_IN in interface outside",
        )).encode(),
        {"addresses", "policies", "source_inventory", "extraction_coverage"},
    ),
    (
        "cisco_ftd",
        "ftd_policies.json",
        json.dumps({
            "format": "cisco-fmc-rest-export-v1",
            "source": "fmc-rest-api",
            "domain": {"id": "dom-1", "name": "Global"},
            "devices": [{"id": "dev-1", "name": "FTD01", "resources": {"ftd_interfaces": []}}],
            "objects": {
                "networkaddresses": [{"id": "n1", "name": "WEB", "type": "Host", "value": "203.0.113.10"}],
                "securityzones": [{"id": "z1", "name": "OUTSIDE", "type": "SecurityZone"}],
            },
            "access_policies": [{
                "id": "acp-1",
                "name": "EdgeACP",
                "rules": [{
                    "id": "r1",
                    "name": "AllowHTTPS",
                    "position": 1,
                    "action": "ALLOW",
                    "sourceZones": {"objects": [{"id": "z1", "name": "OUTSIDE", "type": "SecurityZone"}]},
                    "destinationNetworks": {"objects": [{"id": "n1", "name": "WEB", "type": "Host"}]},
                }],
            }],
        }).encode(),
        {"policies", "addresses", "security_zones", "access_control_policies", "source_inventory", "extraction_coverage"},
    ),
    (
        "checkpoint",
        "cp_policies.json",
        json.dumps({
            "format": "checkpoint-export-v1",
            "responses": [
                {"command": "show-hosts", "data": {"objects": [
                    {"uid": "h1", "name": "WEB", "type": "host", "ipv4-address": "203.0.113.10"},
                ]}},
                {"command": "show-packages", "data": {"packages": [
                    {"uid": "p1", "name": "Standard", "access-layers": [{"uid": "l1", "name": "Network"}]},
                ]}},
                {"command": "show-access-rulebase", "data": {
                    "uid": "l1",
                    "name": "Network",
                    "rulebase": [{
                        "uid": "r1",
                        "name": "Rule1",
                        "rule-number": 1,
                        "type": "access-rule",
                        "enabled": True,
                        "source": ["h1"],
                        "destination": ["h1"],
                        "service": [],
                        "action": "act-allow",
                    }],
                    "objects-dictionary": [
                        {"uid": "h1", "name": "WEB", "type": "host", "ipv4-address": "203.0.113.10"},
                        {"uid": "act-allow", "name": "Accept", "type": "RulebaseAction"},
                    ],
                }},
            ],
        }).encode(),
        {"policies", "addresses", "source_inventory", "extraction_coverage"},
    ),
])
def test_multivendor_progressive_policy_preview_matches_full_and_restores(vendor, filename, source, expected_deferred):
    client = create_app({"TESTING": True}).test_client()

    def preview(**options):
        response = client.post("/api/preview", data={
            "source_vendor": vendor, "file": (io.BytesIO(source), filename), **options,
        })
        assert response.status_code == 200
        return response.get_json()

    full, initial = preview(), preview(defer_details="true")
    deferred = initial.pop("deferred_sections")
    assert set(deferred) == expected_deferred
    assert initial["summary"]["objects"] == full["summary"]["objects"]
    assert initial["summary"]["scopes"] == full["summary"]["scopes"]

    restored_client = create_app({"TESTING": True}).test_client()
    for section, count in deferred.items():
        if vendor == "cisco_ftd" and section in {"access_control_policies", "security_zones"}:
            assert section not in initial["sections"]
        else:
            assert initial["sections"][section] == []
        expected_rows = full["sections"][section]
        assert count == len(expected_rows) > 0
        request = {"source_vendor": vendor, "source_digest": initial["source_digest"], "section": section}
        response = client.post("/api/preview/section", json=request)
        assert response.status_code == 200
        rows = response.get_json()["rows"]
        assert rows == expected_rows
        initial["sections"][section] = rows
        if vendor == "cisco_asa" and section == "source_inventory":
            # The legacy top-level inventory is retained for older consumers.
            initial["inventory"] = full["inventory"]

        assert restored_client.post("/api/preview/section", json=request).status_code == 410
        request.pop("source_digest")
        restored = restored_client.post("/api/preview/section", json={**request, "source": initial["source_evidence"]})
        assert restored.status_code == 200
        assert restored.get_json()["rows"] == rows
        restored_client = create_app({"TESTING": True}).test_client()

    if vendor == "cisco_asa":
        assert initial["source"]["addresses"] == []
        initial["source"]["addresses"] = full["source"]["addresses"]
        assert initial["summary"]["address_inventory"]["completeness"] == "deferred"
        initial["summary"]["address_inventory"] = full["summary"]["address_inventory"]
    if vendor == "checkpoint":
        # Section requests restore presentation rows. Duplicate source and
        # traversal payloads stay compact in the progressive response.
        assert full.pop("deferred_sections") == {}
        for field in ("hosts", "access_rules"):
            assert initial["source"][field] == [] and full["source"][field]
            initial["source"][field] = full["source"][field]
        assert initial["derived"]["policy_traversal"] == [] and full["derived"]["policy_traversal"]
        initial["derived"]["policy_traversal"] = full["derived"]["policy_traversal"]
    assert initial == full


def test_juniper_deferred_preview_loads_large_sections_from_cached_analysis():
    source = "\n".join((
        "set security zones security-zone trust",
        "set security address-book global address web 203.0.113.10/32",
        "set security address-book global address-set web-group address web",
        "set security policies from-zone trust to-zone trust policy web match source-address web",
        "set security policies from-zone trust to-zone trust policy web match destination-address any",
        "set security policies from-zone trust to-zone trust policy web match application any",
        "set security policies from-zone trust to-zone trust policy web then permit",
    )).encode()
    client = create_app({"TESTING": True}).test_client()

    def preview(**options):
        response = client.post("/api/preview", data={
            "source_vendor": "juniper_srx", "file": (io.BytesIO(source), "srx.set"), **options,
        })
        assert response.status_code == 200
        return response.get_json()

    full, initial = preview(), preview(defer_details="true")
    deferred = initial["deferred_sections"]
    assert set(deferred) == {"addresses", "address_groups", "policies", "source_inventory", "extraction_coverage",
                             "effective_objects", "inheritance", "group_inheritance", "detailed_provenance",
                             "services", "service_groups", "idp_rules", "utm_profiles",
                             "juniper_firewall_filters", "juniper_nat_pools", "juniper_dhcp_pools"}
    assert "effective_objects" not in initial["relationships"]
    assert "inheritance_view" not in initial["relationships"]
    assert "inheritance" not in initial["relationships"]
    assert len(json.dumps(initial)) < len(json.dumps(full))
    for section in ("addresses", "address_groups", "policies"):
        assert initial["sections"][section] == []
        request = {"source_vendor": "juniper_srx", "source_digest": initial["source_digest"], "section": section}
        response = client.post("/api/preview/section", json=request)
        assert response.status_code == 200
        assert response.get_json()["rows"] == full["sections"][section]
    inventory_request = {"source_vendor": "juniper_srx", "source_digest": initial["source_digest"],
                         "section": "source_inventory"}
    inventory = client.post("/api/preview/section", json=inventory_request)
    assert inventory.status_code == 200
    assert inventory.get_json()["rows"] == full["sections"]["source_inventory"]
    assert deferred["source_inventory"] == len(full["sections"]["source_inventory"])
    for section in ("effective_objects", "inheritance", "group_inheritance", "detailed_provenance"):
        assert initial["sections"][section] == []
        request = {"source_vendor": "juniper_srx", "source_digest": initial["source_digest"], "section": section}
        response = client.post("/api/preview/section", json=request)
        assert response.status_code == 200
        rows = response.get_json()["rows"]
        assert len(rows) == deferred[section]
        assert rows == full["sections"][section]

def test_source_preview_and_excel_use_opaque_cached_fortigate_analysis():
    client = create_app({"TESTING": True}).test_client()

    preview = _post(client, "/api/preview")
    assert preview.status_code == 200
    payload = preview.get_json()
    assert payload["vendor"] == "fortigate"
    assert len(payload["sections"]["interfaces"]) == 1
    assert "interfaces" in payload["sections"]
    assert "policies" in payload["sections"]
    assert "canonical_ir" not in str(payload)

    workbook = client.post("/api/extract/excel", json={"source_vendor": "fortigate", "source": payload["source_evidence"]})
    assert workbook.status_code == 200
    assert workbook.mimetype == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    sheets = load_workbook(io.BytesIO(workbook.data), read_only=True).sheetnames
    assert "Interfaces" in sheets


def test_cached_and_uncached_fortigate_source_reports_are_equivalent():
    app = create_app({"TESTING": True})

    def analyze(use_cache):
        with app.test_request_context(
            "/api/preview",
            method="POST",
            data={"file": (io.BytesIO(FORTIGATE_SOURCE.encode()), "source.conf")},
        ):
            return analyze_request_source({}, "fortigate", use_cache=use_cache).analysis

    cached = analyze(use_cache=True)
    uncached = analyze(use_cache=False)
    reporter = source_reporters.get("fortigate")
    cached_report = normalize_web_report(
        reporter.build_preview(cached, include_source_commands=False), "fortigate",
    )
    uncached_report = normalize_web_report(
        reporter.build_preview(uncached, include_source_commands=False), "fortigate",
    )

    assert cached_report == uncached_report
    assert app.extensions["analysis_cache"].stats()["loads"] == 1


def test_source_is_reanalyzed_for_each_request_and_survives_restart(monkeypatch):
    client = create_app({'TESTING': True}).test_client()
    reporter = source_reporters.get('fortigate')
    original = reporter.analyze_source
    calls = []
    def analyze(source, **options):
        calls.append(source)
        return original(source, **options)
    monkeypatch.setattr(reporter, 'analyze_source', analyze)
    preview = client.post('/api/preview', data={'file': (io.BytesIO(FORTIGATE_SOURCE.encode()), 'source.conf')}).get_json()
    assert 'preview_id' not in preview
    restarted = create_app({'TESTING': True}).test_client()
    response = restarted.post('/api/extract/excel', json={'source_vendor': 'fortigate', 'source': preview['source_evidence']})
    assert response.status_code == 200
    assert len(calls) == 2
    assert restarted.post('/api/conversion', json={'source': preview['source_evidence'], 'pair': 'fortigate_to_palo_alto', 'scope': 'full'}).status_code == 201

def test_source_excel_vendor_mismatch_does_not_use_cached_preview():
    client = create_app({"TESTING": True}).test_client()
    preview = _post(client, "/api/preview").get_json()

    response = client.post(
        "/api/extract/excel",
        data={"source_vendor": "unknown", "source": preview["source_evidence"]},
        content_type="multipart/form-data",
    )
    assert response.status_code == 422

def test_fortigate_preview_exposes_policy_fields_and_overview_sections():
    client = create_app({"TESTING": True}).test_client()
    response = client.post(
        "/api/preview",
        data={"source_vendor": "fortigate", "file": (io.BytesIO(FORTIGATE_SOURCE.encode()), "fortigate.conf")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    report = response.get_json()
    policy = report["sections"]["policies"][0]
    assert policy["source_addresses"] == ["all"]
    assert policy["destination_addresses"] == ["all"]
    assert policy["schedule"] == "always"
    assert len(report["sections"]["routes"]) == 1
    assert report["sections"]["vpn_tunnels"] == []
    assert report["sections"]["vpn_phase2"] == []
    assert report["summary"]["unsupported_count"] == report["summary"]["source_only_count"]
    assert report["summary"]["records"] == len(report["sections"]["source_inventory"])


def test_fortigate_preview_preserves_ipv6_policy_addresses():
    source_policy = FortiGateSourceReporter().analyze_source(FORTIGATE_IPV6_POLICY_SOURCE).extracted.config.firewall.firewall_policies[0]
    assert source_policy.srcaddr is None
    assert source_policy.dstaddr is None
    client = create_app({"TESTING": True}).test_client()
    response = client.post(
        "/api/preview",
        data={"source_vendor": "fortigate", "file": (io.BytesIO(FORTIGATE_IPV6_POLICY_SOURCE.encode()), "fortigate.conf")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    policy = response.get_json()["sections"]["policies"][0]
    assert policy["source_addresses"] is None
    assert policy["source_addresses_ipv6"] == ["SRC-V6"]
    assert policy["destination_addresses"] is None
    assert policy["destination_addresses_ipv6"] == ["DST-V6"]


def test_all_registered_sources_advertise_view_report():
    client = create_app({"TESTING": True}).test_client()
    payload = client.get("/api/vendors").get_json()
    sources = payload["sources"]
    assert "targets" not in payload
    assert {item["vendor_id"] for item in sources} >= {"fortigate", "palo_alto"}
    assert all(item["web_report"] is True for item in sources)


def test_removed_source_diagnostics_endpoint_is_not_exposed():
    client = create_app({"TESTING": True}).test_client()

    assert client.post("/api/diagnostics").status_code == 404

@pytest.mark.parametrize(("vendor", "filename", "source"), ALL_VENDOR_SOURCE_CASES)
def test_api_preview_contract_for_every_vendor(vendor, filename, source):
    required_sections = {"interfaces", "addresses", "address_groups", "services", "service_groups",
                         "schedules", "policies", "nat", "routes", "vpn_tunnels", "vpn_phase2",
                         "validation", "unresolved_references"}
    client = create_app({"TESTING": True}).test_client()
    response = client.post(
        "/api/preview",
        data={"source_vendor": vendor, "file": (io.BytesIO(source.encode()), filename)},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200, response.get_json()
    report = response.get_json()
    assert report["vendor"] == vendor
    assert isinstance(report["summary"]["objects"], dict)
    assert isinstance(report["summary"]["validation"], dict)
    assert required_sections <= set(report["sections"])
    assert all(isinstance(report["sections"][name], list) for name in required_sections)
    json.dumps(report)

def test_orjson_provider_handles_standard_and_fallback_types():
    from dataclasses import dataclass
    from datetime import datetime, timezone
    import uuid

    @dataclass
    class _Row:
        name: str
        count: int

    app = create_app({"TESTING": True})
    uid = uuid.UUID("12345678-1234-5678-1234-567812345678")
    now = datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc)
    payload = {
        "row": _Row("fw", 2),
        "uuid": uid,
        "ts": now,
        1: "int-key",
        "big": 1 << 80,
    }
    serialized = app.json.dumps(payload)
    decoded = app.json.loads(serialized)
    assert decoded["row"] == {"name": "fw", "count": 2}
    assert decoded["uuid"] == str(uid)
    assert decoded["ts"] == "Tue, 08 Dec 2026 10:00:00 GMT"
    assert decoded["1"] == "int-key"
    assert decoded["big"] == 1 << 80

    with app.app_context():
        resp = app.json.response({"ok": True, 2: "two", "ts": now})
        assert resp.mimetype == "application/json"
        assert resp.get_json() == {"ok": True, "2": "two", "ts": "Tue, 08 Dec 2026 10:00:00 GMT"}


def test_report_pages_match_full_section_and_search_before_slicing():
    client = create_app({"TESTING": True}).test_client()
    source = ("config firewall address\n" + "".join(
        f" edit page-{i}\n set subnet 192.0.2.{i + 1} 255.255.255.255\n next\n"
        for i in range(6)) + "end\n").encode()
    initial = client.post("/api/preview", data={
        "source_vendor": "fortigate", "file": (io.BytesIO(source), "paged.conf"), "defer_details": "true",
    })
    assert initial.status_code == 200
    preview = initial.get_json()
    payload = {"source_vendor": "fortigate", "source_digest": preview["source_digest"],
               "evidence_id": preview["evidence_id"], "section": "addresses"}
    full = client.post("/api/preview/section", json=payload).get_json()["rows"]
    collected = []
    offset = 0
    while offset is not None:
        response = client.post("/api/preview/section", json={**payload, "page": {"offset": offset, "limit": 2}})
        assert response.status_code == 200
        page = response.get_json()
        assert page["total"] == len(full)
        assert len(page["rows"]) <= 2
        collected.extend(page["rows"])
        offset = page["next_offset"]
    assert collected == full
    response = client.post("/api/preview/section", json={**payload, "page": {"offset": 0, "limit": 1, "search": "page-5"}})
    assert response.status_code == 200
    page = response.get_json()
    assert page["total"] == 1 and page["next_offset"] is None
    assert page["rows"][0]["name"] == "page-5"
    for invalid in ({"offset": -1}, {"limit": 501}, {"search": "x" * 257}):
        assert client.post("/api/preview/section", json={**payload, "page": invalid}).status_code == 400
