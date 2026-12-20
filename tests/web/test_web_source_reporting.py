import io
import json
from importlib import import_module
from pathlib import Path

import pytest
from openpyxl import load_workbook

from fwmigrate.web import create_app, source_reporters
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.source_reporting.web_report import normalize_web_report
from fwmigrate.web_support.request_source import analyze_request_source


def test_malformed_secret_bearing_source_returns_safe_client_errors():
    client = create_app({"TESTING": True}).test_client()
    source = b'<config><password>ERROR_SECRET_SENTINEL</password>'
    for route in ("/api/preview", "/api/extract/excel"):
        response = client.post(route, data={"source_vendor": "palo_alto",
            "file": (io.BytesIO(source), "invalid.xml")}, content_type="multipart/form-data")
        assert response.status_code == 400
        assert b"ERROR_SECRET_SENTINEL" not in response.data
        assert b"input_value" not in response.data


def test_streamed_excel_download_holds_and_releases_artifact_budget():
    artifact_limit = 8 * 1024 * 1024
    app = create_app({
        "TESTING": True,
        "MAX_EXPORT_ARTIFACT_BYTES": artifact_limit,
        "MAX_EXPORT_ARTIFACT_STORAGE_BYTES": artifact_limit,
        "EXPORT_ARTIFACT_SPOOL_THRESHOLD_BYTES": 1024,
    })
    response = app.test_client().post(
        "/api/extract/excel",
        data={
            "source_vendor": "fortigate",
            "file": (io.BytesIO(FORTIGATE_SOURCE.encode()), "sample.conf"),
        },
        content_type="multipart/form-data",
        buffered=False,
    )

    assert response.status_code == 200
    budget = app.extensions["artifact_storage_budget"]
    assert budget.reserved_bytes == artifact_limit
    response.close()
    assert budget.reserved_bytes == 0


def test_excel_artifact_limit_returns_413_and_releases_budget():
    app = create_app({
        "TESTING": True,
        "MAX_EXPORT_ARTIFACT_BYTES": 1024,
        "MAX_EXPORT_ARTIFACT_STORAGE_BYTES": 1024,
        "EXPORT_ARTIFACT_SPOOL_THRESHOLD_BYTES": 512,
    })
    response = app.test_client().post(
        "/api/extract/excel",
        data={
            "source_vendor": "fortigate",
            "file": (io.BytesIO(FORTIGATE_SOURCE.encode()), "sample.conf"),
        },
        content_type="multipart/form-data",
    )

    assert response.status_code == 413
    assert app.extensions["artifact_storage_budget"].reserved_bytes == 0


PALO_SOURCE = '<config><shared><address><entry name="web"><ip-netmask>203.0.113.10</ip-netmask><future-password>palo-web-secret</future-password></entry></address></shared></config>'
FORTIGATE_SOURCE = """config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "web"
        set srcintf "port1"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
        set action accept
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
    next
end
"""

FORTIGATE_IPV6_POLICY_SOURCE = """config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
end
config firewall address6
    edit "SRC-V6"
        set ip6 2001:db8:1::/64
    next
    edit "DST-V6"
        set ip6 2001:db8:2::/64
    next
end
config firewall policy
    edit 60
        set srcintf "port1"
        set dstintf "port1"
        set srcaddr6 "SRC-V6"
        set dstaddr6 "DST-V6"
        set service "ALL"
        set schedule always
        set action accept
    next
end
"""


EXCEL_SOURCE_CASES = (
    ("fortigate", FORTIGATE_SOURCE), ("palo_alto", PALO_SOURCE),
)
ALL_VENDOR_SOURCE_CASES = (
    ("fortigate", "fg.conf", FORTIGATE_SOURCE),
    ("palo_alto", "pan.xml", PALO_SOURCE),
    ("checkpoint", "cp.json", '{"format": "checkpoint-export-v1", "responses": []}'),
    ("cisco_asa", "asa.cfg", "hostname asa-gw\ninterface GigabitEthernet0/0\n nameif inside\n"),
    ("cisco_ftd", "ftd.json", '{"format": "cisco-fdm-rest-export-v1", "responses": []}'),
    ("juniper_srx", "srx.txt", "set system host-name srx-gw\nset security zones security-zone trust\n"),
)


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
        {"addresses", "policies", "source_inventory"},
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
        {"policies", "addresses", "security_zones", "access_control_policies"},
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
        {"policies", "addresses"},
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
        is_asa_inventory = vendor == "cisco_asa" and section == "source_inventory"
        if is_asa_inventory:
            assert initial["inventory"] == []
            expected_rows = full["inventory"]
        else:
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
        if is_asa_inventory:
            initial["inventory"] = rows
        else:
            initial["sections"][section] = rows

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
    assert set(deferred) == {"addresses", "address_groups", "policies", "source_inventory",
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
    assert inventory.get_json()["rows"] == full["inventory"]
    assert deferred["source_inventory"] == len(full["inventory"])
    for section in ("effective_objects", "inheritance", "group_inheritance", "detailed_provenance"):
        assert initial["sections"][section] == []
        request = {"source_vendor": "juniper_srx", "source_digest": initial["source_digest"], "section": section}
        response = client.post("/api/preview/section", json=request)
        assert response.status_code == 200
        rows = response.get_json()["rows"]
        assert len(rows) == deferred[section]
        assert rows == full["sections"][section]


@pytest.mark.parametrize('profile', ['fast', 'full'])
@pytest.mark.parametrize('vendor,source', EXCEL_SOURCE_CASES, ids=[case[0] for case in EXCEL_SOURCE_CASES])
def test_all_vendor_exports_preserve_oversized_sanitized_evidence(profile, vendor, source):
    warning = 'x' * 32767 + '=retained-tail\x01 password overflow-secret'
    reporter = source_reporters.get(vendor)
    output = io.BytesIO()
    reporter.export_excel(reporter.analyze_source(source), output, profile=profile,
                          collection_status='PARTIAL', collection_warnings=[warning])
    workbook = load_workbook(output)
    rows = [row for row in list(workbook['Text Overflow'].values)[1:] if row[0] == 'Collection Evidence']
    reconstructed = ''.join(row[4] for row in rows)
    assert reconstructed == 'x' * 32767 + '=retained-tail\\u0001 password [REDACTED]'
    assert 'overflow-secret' not in str([row for sheet in workbook for row in sheet.values])
    assert all(cell.data_type != 'f' for row in workbook['Text Overflow'] for cell in row)


@pytest.mark.parametrize('profile', ['fast', 'full'])
def test_fortigate_excel_keeps_control_characters_and_all_large_group_members(profile):
    names = [f'member-{index:04}-' + 'x' * 48 for index in range(600)]
    source = ('config firewall address\n' + ''.join(
        f'edit {name}\nset subnet 192.0.2.1 255.255.255.255\nnext\n' for name in names)
        + 'end\nconfig firewall addrgrp\nedit large\nset comment "visible\x01é"\nset member '
        + ' '.join(names) + '\nnext\nend\n')
    client = create_app({'TESTING': True}).test_client()
    response = client.post('/api/extract/excel', data={'source_vendor': 'fortigate', 'excel_profile': profile,
        'file': (io.BytesIO(source.encode()), 'large.conf')}, content_type='multipart/form-data')
    assert response.status_code == 200, response.get_json()
    workbook = load_workbook(io.BytesIO(response.data))
    rows = list(workbook['Text Overflow'].values)[1:]
    members = ''.join(row[4] for row in rows if row[:2] == ('Address Groups', 'D4'))
    assert members.splitlines() == names
    assert any(cell.value == 'visible\\u0001é' for row in workbook['Address Groups'] for cell in row)
    if profile == 'full':
        inventory = ''.join(row[4] for row in rows if row[0] == 'FortiGate Source Inventory')
        assert all(name in inventory for name in names)


@pytest.mark.parametrize(("vendor", "filename", "source"), ALL_VENDOR_SOURCE_CASES)
def test_partial_snapshot_excel_preserves_collection_evidence(vendor, filename, source):
    from fwmigrate.collection.snapshot import FORMAT

    client = create_app({"TESTING": True}).test_client()
    parts = [{"name": "unavailable", "status": "PERMISSION_DENIED", "complete": False, "count": None}]
    snapshot = {
        "format": FORMAT, "vendor_id": vendor, "source_name": filename,
        "collection_method": "test", "status": "PARTIAL", "source_text": source,
        "parts": parts, "warnings": ["password evidence-secret", "=1+1"],
    }
    response = client.post("/api/extract/excel", json={
        "source_vendor": vendor, "source": snapshot, "excel_profile": "fast",
    })
    assert response.status_code == 200
    workbook = load_workbook(io.BytesIO(response.data))
    try:
        summary = {row[1]: row[2] for row in workbook["Summary"].values if len(row) >= 3 and row[1]}
        assert summary["Source File"] == filename
        assert summary["Collection Status"] == "PARTIAL"
        assert "Missing configuration is unknown" in summary["Collection Completeness"]
        evidence = workbook["Collection Evidence"]
        rows = list(evidence.values)
        assert ("unavailable", "PERMISSION_DENIED", False, None) in [row[:4] for row in rows]
        assert all(cell.data_type != "f" for row in evidence for cell in row)
        values = str([row for sheet in workbook for row in sheet.values])
        assert "evidence-secret" not in values
    finally:
        workbook.close()


@pytest.mark.parametrize("vendor,source", EXCEL_SOURCE_CASES)
@pytest.mark.parametrize("profile", ("fast", "full"))
def test_excel_rejects_failed_collection_snapshot(vendor, source, profile):
    from fwmigrate.collection.snapshot import FORMAT

    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/extract/excel", json={
        "source_vendor": vendor, "excel_profile": profile,
        "source": {"format": FORMAT, "vendor_id": vendor, "status": "FAILED", "source_text": source},
    })
    assert response.status_code == 400
    assert response.get_json()["error"] == "Invalid source configuration"


@pytest.mark.parametrize("vendor,source", EXCEL_SOURCE_CASES)
@pytest.mark.parametrize("profile", ("fast", "full"))
def test_uploaded_excel_preserves_filename_without_inventing_collection(vendor, source, profile):
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/extract/excel", data={
        "source_vendor": vendor, "excel_profile": profile,
        "file": (io.BytesIO(source.encode()), "=source.conf"),
    })
    assert response.status_code == 200
    workbook = load_workbook(io.BytesIO(response.data))
    try:
        assert "Collection Evidence" not in workbook.sheetnames
        assert any(row[1] == "Source File" and row[2] == "'=source.conf"
                   for row in workbook["Summary"].values if len(row) >= 3)
        assert all(cell.data_type != "f" for row in workbook["Summary"] for cell in row)
    finally:
        workbook.close()


def test_panos_fast_does_not_build_source_appendix(monkeypatch):
    from fwmigrate.vendors.palo_alto.export.excel_rows import ROW_BUILDERS

    def unexpected_appendix(context):
        pytest.fail("FAST must skip XML appendix processing")

    monkeypatch.setitem(ROW_BUILDERS, "PAN-OS Source Appendix", unexpected_appendix)
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/extract/excel", data={
        "source_vendor": "palo_alto", "excel_profile": "fast",
        "file": (io.BytesIO(PALO_SOURCE.encode()), "pan.xml"),
    })
    assert response.status_code == 200
    workbook = load_workbook(io.BytesIO(response.data))
    try:
        summary = str(list(workbook["Summary"].values))
        for name in ("PAN-OS Source Inventory", "Extraction Coverage", "PAN-OS Source Appendix"):
            assert name not in workbook.sheetnames
            assert name in summary
    finally:
        workbook.close()


def test_panos_excel_defaults_to_fast_and_explicit_full_is_preserved():
    client = create_app({"TESTING": True}).test_client()
    default = client.post("/api/extract/excel", buffered=True, data={
        "source_vendor": "palo_alto", "file": (io.BytesIO(PALO_SOURCE.encode()), "pan.xml"),
    })
    full = client.post("/api/extract/excel", buffered=True, data={
        "source_vendor": "palo_alto", "excel_profile": "full",
        "file": (io.BytesIO(PALO_SOURCE.encode()), "pan.xml"),
    })
    other = client.post("/api/extract/excel", buffered=True, data={
        "source_vendor": "fortigate", "file": (io.BytesIO(FORTIGATE_SOURCE.encode()), "source.conf"),
    })
    assert default.status_code == full.status_code == other.status_code == 200
    default_book, full_book, other_book = [load_workbook(io.BytesIO(item.data), read_only=True) for item in (default, full, other)]
    try:
        evidence_sheets = {"PAN-OS Source Inventory", "Extraction Coverage", "PAN-OS Source Appendix"}
        assert evidence_sheets <= set(full_book.sheetnames)
        assert evidence_sheets.isdisjoint(default_book.sheetnames)
        assert default_book["Addresses"]["A2"].value == "Back to Summary"
        assert "FortiGate" in str(other_book["Summary"]["A1"].value)
    finally:
        default_book.close()
        full_book.close()
        other_book.close()


def _post(client, path, **fields):
    data = {"source_vendor": "fortigate", **fields}
    if path == "/api/preview" or "file" not in data:
        data["file"] = (io.BytesIO(FORTIGATE_SOURCE.encode()), "source.conf")
    return client.post(path, data=data, content_type="multipart/form-data")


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
    assert restarted.post('/api/migration/requirements', json={'source': preview['source_evidence']}).status_code == 200


def test_source_excel_rejects_missing_input_and_unknown_vendor():
    client = create_app({"TESTING": True}).test_client()

    missing = client.post("/api/extract/excel", data={"source_vendor": "fortigate"})
    assert missing.status_code == 400

    unknown = _post(client, "/api/preview", source_vendor="unknown")
    assert unknown.status_code == 400


@pytest.mark.parametrize('route', ['/api/preview', '/api/extract/excel'])
def test_source_decode_errors_do_not_expose_exception_text(monkeypatch, route):
    import fwmigrate.web_api.source as source_api
    from fwmigrate.web_support.reporting import ConfigurationDecodeError

    monkeypatch.setattr(source_api, 'analyze_request_source',
                        lambda *args, **kwargs: (_ for _ in ()).throw(ConfigurationDecodeError('SYNTHETIC_DECODE_SECRET')))
    client = create_app({'TESTING': True}).test_client()
    response = client.post(route, data={'source_vendor': 'fortigate',
        'file': (io.BytesIO(b'valid input'), 'source.conf')})
    assert response.status_code == 400
    payload = response.get_json()
    assert payload['error'] == 'Configuration file is not valid UTF-8.'
    assert payload['stage'] == 'decode'
    assert 'SYNTHETIC_DECODE_SECRET' not in response.get_data(as_text=True)


def test_excel_unavailable_error_does_not_expose_exception_text(monkeypatch):
    import fwmigrate.web_api.source as source_api
    from fwmigrate.source_reporting import ExcelExportUnavailableError

    reporter = source_api.source_reporters.get('fortigate')
    monkeypatch.setattr(reporter, 'export_excel',
                        lambda *args, **kwargs: (_ for _ in ()).throw(ExcelExportUnavailableError('SYNTHETIC_EXPORT_SECRET')))
    response = create_app({'TESTING': True}).test_client().post('/api/extract/excel', data={
        'source_vendor': 'fortigate', 'file': (io.BytesIO(FORTIGATE_SOURCE.encode()), 'source.conf'),
    })
    assert response.status_code == 503
    assert response.get_json()['error'] == 'Excel export is unavailable for this source.'
    assert 'SYNTHETIC_EXPORT_SECRET' not in response.get_data(as_text=True)


def test_source_excel_vendor_mismatch_does_not_use_cached_preview():
    client = create_app({"TESTING": True}).test_client()
    preview = _post(client, "/api/preview").get_json()

    response = client.post(
        "/api/extract/excel",
        data={"source_vendor": "unknown", "source": preview["source_evidence"]},
        content_type="multipart/form-data",
    )
    assert response.status_code == 422


def test_palo_alto_upload_cached_preview_and_excel_redact_secrets():
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/preview", data={"source_vendor": "palo_alto", "file": (io.BytesIO(PALO_SOURCE.encode()), "pan.xml")}, content_type="multipart/form-data")
    assert response.status_code == 200
    payload = response.get_json()
    workbook = client.post("/api/extract/excel", json={"source_vendor": "palo_alto", "source": payload["source_evidence"]})
    assert workbook.status_code == 200
    assert b"palo-web-secret" not in response.data + workbook.data


@pytest.mark.parametrize('profile', ('fast', 'full'))
def test_palo_alto_excel_preserves_secret_like_object_names_after_upload(profile):
    client = create_app({'TESTING': True}).test_client()
    source = b'''<config><password>xml-secret</password><shared><address>
      <entry name="token object"><ip-netmask>192.0.2.1</ip-netmask></entry>
    </address></shared></config>'''
    preview = client.post('/api/preview', data={
        'source_vendor': 'palo_alto', 'file': (io.BytesIO(source), 'pan.xml'),
    })
    assert preview.status_code == 200
    evidence = preview.get_json()['source_evidence']
    response = client.post('/api/extract/excel', json={
        'source_vendor': 'palo_alto', 'source': evidence, 'excel_profile': profile,
    })
    assert response.status_code == 200
    workbook = load_workbook(io.BytesIO(response.data), read_only=True)
    try:
        names = [row[0] for row in workbook['Addresses'].iter_rows(min_row=4, values_only=True)]
        assert names == ['token object']
        values = str([row for sheet in workbook for row in sheet.values])
        assert 'xml-secret' not in values + str(evidence)
    finally:
        workbook.close()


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
    source_policy = FortiGateSourceReporter().analyze_source(FORTIGATE_IPV6_POLICY_SOURCE).extracted.config.policies[0]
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


@pytest.mark.parametrize("transport", ("upload", "preview"))
@pytest.mark.parametrize(("vendor", "fixture", "excluded"), (
    ("fortigate", "example_fortigate.conf", {"FortiGate Source Inventory", "Extraction Coverage"}),
    ("palo_alto", "example_palo_alto.xml", {"PAN-OS Source Inventory", "Extraction Coverage", "PAN-OS Source Appendix"}),
))
def test_excel_selector_reaches_real_vendor_profiles(vendor, fixture, excluded, transport, monkeypatch):
    client = create_app({"TESTING": True}).test_client()
    path = Path(__file__).parents[1] / "fixtures" / fixture
    source = path.read_bytes()
    filename = path.name
    evidence = None
    if transport == "preview":
        preview = client.post("/api/preview", data={
            "source_vendor": vendor, "file": (io.BytesIO(source), filename),
        }, content_type="multipart/form-data")
        assert preview.status_code == 200
        evidence = preview.get_json()["source_evidence"]
    import fwmigrate.source_reporting.excel_lifecycle as excel_lifecycle
    original_writer = excel_lifecycle._ReportExcelWriter
    original_fast_writer = excel_lifecycle._ReportFastExcelWriter
    write_modes = []

    def writer_factory(workbook, archive):
        write_modes.append(workbook.write_only)
        return original_writer(workbook, archive)

    def fast_writer_factory(workbook, archive):
        write_modes.append(workbook.write_only)
        return original_fast_writer(workbook, archive)

    monkeypatch.setattr(excel_lifecycle, "_ReportExcelWriter", writer_factory)
    monkeypatch.setattr(excel_lifecycle, "_ReportFastExcelWriter", fast_writer_factory)
    workbooks = {}
    for profile in ("fast", "full"):
        if transport == "preview":
            response = client.post("/api/extract/excel", json={
                "source_vendor": vendor, "excel_profile": profile, "source": evidence,
            })
        else:
            response = client.post("/api/extract/excel", data={
                "source_vendor": vendor, "excel_profile": profile,
                "file": (io.BytesIO(source), filename),
            }, content_type="multipart/form-data")
        assert response.status_code == 200, (vendor, profile, response.get_json())
        workbooks[profile] = load_workbook(io.BytesIO(response.data))
    assert write_modes == [True, vendor in {"fortigate", "palo_alto"}]
    fast, full = workbooks["fast"], workbooks["full"]
    if vendor in {"fortigate", "palo_alto"}:
        for workbook in (fast, full):
            assert "Collection Evidence" not in workbook.sheetnames
            assert "Collection Status" not in str(list(workbook["Summary"].values))
        assert "CONFIGURATION INVENTORY" in {row[0] for row in full["Summary"].values}
    if vendor == "palo_alto":
        for workbook in (fast, full):
            assert "Review Required" in workbook.sheetnames
            assert "Validation" not in workbook.sheetnames
    assert excluded <= set(full.sheetnames)
    assert excluded.isdisjoint(fast.sheetnames)
    assert set(fast.sheetnames) <= set(full.sheetnames)
    assert fast.sheetnames[0] == full.sheetnames[0] == "Summary"
    header_row = 3
    for name in fast.sheetnames:
        if name == "Summary":
            continue
        fast_sheet, full_sheet = fast[name], full[name]
        assert fast_sheet.sheet_view.showGridLines is not False
        assert full_sheet.sheet_view.showGridLines is not False
        fast_rows = list(fast_sheet.iter_rows(min_row=header_row, values_only=True))
        full_rows = list(full_sheet.iter_rows(min_row=header_row, values_only=True))
        if vendor == "fortigate" and name == "Unsupported":
            # FortiGate redirects its inventory reference in FAST exports.
            fast_rows = [row[:-1] for row in fast_rows]
            full_rows = [row[:-1] for row in full_rows]
        if name == "Review Required" and vendor in {"fortigate", "palo_alto"}:
            from tests.support.excel import comparable_review_rows

            inventory = "FortiGate Source Inventory" if vendor == "fortigate" else "PAN-OS Source Inventory"
            full_rows = comparable_review_rows(full_rows, inventory)
            fast_rows = comparable_review_rows(fast_rows, "Not included in FAST")
        assert fast_rows == full_rows, (vendor, name)
        assert fast_sheet.freeze_panes == full_sheet.freeze_panes
        if fast_sheet.max_row > header_row:
            assert fast_sheet.auto_filter.ref == full_sheet.auto_filter.ref, (vendor, name)
        for row in fast_sheet.iter_rows(min_row=header_row + 1):
            for cell in row:
                if vendor in {"fortigate", "palo_alto"} and cell.has_style:
                    assert cell.alignment.wrap_text and cell.alignment.vertical == "top"
                else:
                    assert not cell.has_style
        for column, dimension in full_sheet.column_dimensions.items():
            if dimension.hidden:
                assert fast_sheet.column_dimensions[column].hidden, (vendor, name, column)
    assert any(cell.hyperlink is not None for row in fast["Summary"] for cell in row)
    assert any(cell.hyperlink is not None for row in full["Summary"] for cell in row)


@pytest.mark.parametrize("vendor", ("fortigate", "palo_alto"))
def test_excel_selector_rejects_invalid_profiles_for_every_vendor(vendor):
    client = create_app({"TESTING": True}).test_client()
    response = client.post("/api/extract/excel", json={"source_vendor": vendor, "excel_profile": "invalid"})
    assert response.status_code == 400
    assert response.get_json()["error"] == "excel_profile must be one of: fast, full"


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


def test_source_reporting_rejects_oversized_upload_and_inline_evidence(monkeypatch):
    request_source = import_module("fwmigrate.web_support.request_source")
    monkeypatch.setattr(request_source, "MAX_BYTES", 64)
    client = create_app({"TESTING": True}).test_client()
    oversized = b"<config>" + (b"x" * 80) + b"</config>"

    for route in ("/api/preview", "/api/extract/excel"):
        response = client.post(
            route,
            data={
                "source_vendor": "palo_alto",
                "file": (io.BytesIO(oversized), "oversized.xml"),
            },
            content_type="multipart/form-data",
        )
        assert response.status_code == 413

    inline = client.post(
        "/api/extract/excel",
        json={
            "source_vendor": "palo_alto",
            "source": {
                "vendor": "palo_alto",
                "source_text": "x" * 65,
            },
        },
    )
    assert inline.status_code == 413


@pytest.mark.parametrize('route', ['/api/preview', '/api/extract/excel'])
@pytest.mark.parametrize('exception_type', [ValueError, KeyError, RuntimeError])
def test_source_failures_keep_synthetic_secrets_private(monkeypatch, caplog, route, exception_type):
    import fwmigrate.web_api.source as source_routes

    def fail(*args, **kwargs):
        raise exception_type('SYNTHETIC_SOURCE_SECRET')

    monkeypatch.setattr(source_routes, 'analyze_request_source', fail)
    response = create_app({'TESTING': True}).test_client().post(route, data={
        'file': (io.BytesIO(b'password SYNTHETIC_SOURCE_SECRET'), 'source.conf'),
    })
    assert response.status_code in {400, 422, 500}
    assert 'SYNTHETIC_SOURCE_SECRET' not in response.get_data(as_text=True) + caplog.text


def test_fortigate_mixed_case_secrets_are_safe_in_snapshot_preview_excel_and_logs(caplog):
    from fwmigrate.collection.contracts import CollectedSource, CollectionStatus
    from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot
    source = ('config system admin\nedit admin\nSET password ENC UPPER_SECRET_SENTINEL\n'
              'ApPeNd private-key "MULTILINE_SECRET_SENTINEL\nTAIL_SECRET_SENTINEL"\n'
              'unset password\nnext\nend\n')
    secrets = ('UPPER_SECRET_SENTINEL', 'MULTILINE_SECRET_SENTINEL', 'TAIL_SECRET_SENTINEL')
    snapshot = make_snapshot(CollectedSource('fortigate', source, 'safe.conf', 'test', CollectionStatus.SUCCESS))
    assert all(secret not in json.dumps(snapshot) for secret in secrets)
    imported = parse_snapshot(json.dumps(snapshot).encode())
    assert all(secret not in imported.source_text for secret in secrets)
    client = create_app({'TESTING': True}).test_client()
    for route in ('/api/preview', '/api/extract/excel'):
        response = client.post(route, data={'source_vendor': 'fortigate',
            'file': (io.BytesIO(json.dumps(snapshot).encode()), 'safe.json')})
        assert response.status_code == 200
        if route.endswith('excel'):
            workbook = load_workbook(io.BytesIO(response.data))
            contents = repr([list(sheet.values) for sheet in workbook])
        else:
            contents = response.get_data(as_text=True)
        assert all(secret not in contents for secret in secrets)
    assert all(secret not in caplog.text for secret in secrets)


@pytest.mark.parametrize(("vendor", "filename", "source"), ALL_VENDOR_SOURCE_CASES)
def test_all_vendors_default_excel_export_has_back_to_summary_in_row_2(vendor, filename, source):
    client = create_app({"TESTING": True}).test_client()
    response = client.post(
        "/api/extract/excel",
        data={"source_vendor": vendor, "file": (io.BytesIO(source.encode()), filename)},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200, (vendor, response.get_json())
    workbook = load_workbook(io.BytesIO(response.data))
    try:
        detail_sheets = [sheet for sheet in workbook.worksheets if sheet.title != "Summary"]
        assert detail_sheets
        for sheet in detail_sheets:
            assert sheet["A1"].value == sheet.title
            assert sheet["A2"].value == "Back to Summary"
            assert sheet["A2"].hyperlink is not None
            assert sheet["A2"].hyperlink.target == "#'Summary'!A1"
    finally:
        workbook.close()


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




@pytest.mark.parametrize("vendor", ["fortigate", "palo_alto"])
def test_address_workspace_nested_references_and_exports(vendor):
    source = """config firewall address
    edit host
        set subnet 192.0.2.1 255.255.255.255
    next
    edit other
        set subnet 192.0.2.2 255.255.255.255
    next
end
config firewall addrgrp
    edit inner
        set member host
    next
    edit outer
        set member inner
    next
end
config firewall policy
    edit 1
        set name rule
        set srcaddr outer
        set dstaddr all
    next
end
config firewall central-snat-map
    edit 2
        set orig-addr host
        set dst-addr host
    next
end
""" if vendor == "fortigate" else """<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
<address><entry name="host"><ip-netmask>192.0.2.1</ip-netmask></entry>
<entry name="other"><ip-netmask>192.0.2.2</ip-netmask></entry></address>
<address-group><entry name="inner"><static><member>host</member></static></entry>
<entry name="outer"><static><member>inner</member></static></entry></address-group>
<rulebase><security><rules><entry name="rule"><source><member>outer</member></source>
<destination><member>any</member></destination></entry></rules></security>
<nat><rules><entry name="translation"><source><member>host</member></source>
<destination><member>host</member></destination></entry></rules></nat></rulebase>
</entry></vsys></entry></devices></config>"""
    client = create_app({"TESTING": True}).test_client()
    base = {"source_vendor": vendor, "source": {"vendor": vendor, "source_text": source}}

    def query(**options):
        response = client.post("/api/source-objects/analysis", json={**base, "analysis_type": "usage", **options})
        assert response.status_code == 200, response.data[:200]
        return response

    page = query(limit=1).get_json()
    assert page["summary"] == {"referenced": 1, "no_references_found": 1}, page
    host = page["results"][0]
    assert host["direct_count"] == 2 and host["direct_reference_occurrences"] == 3
    assert host["indirect_count"] == 2
    detail = query(focus=host["object_id"]).get_json()["results"][0]
    assert {e["source_section"] for e in detail["indirect"]} == {"address_groups", "policies"}
    assert query(offset=1).get_json()["results"][0]["name"] == "other"
    preview = client.post("/api/preview", data={"source_vendor": vendor, "file": (
        io.BytesIO(source.encode()), "test.conf" if vendor == "fortigate" else "test.xml")}).get_json()
    original = next(r for r in preview["sections"]["addresses"] if r["name"] == "host")
    for key in ("object_id", "address_kind", "normalized_value", "scope_id"):
        assert original[key] == host[key]
    for edge in detail["direct"] + detail["indirect"]:
        assert edge["source_object_id"] in {r["object_id"] for r in preview["sections"][edge["source_section"]]}
    assert page["source_digest"] == preview["source_digest"]
    changed = query(source={"vendor": vendor, "source_text": source.replace("192.0.2.1", "198.51.100.7")}).get_json()
    assert changed["source_digest"] != page["source_digest"]
    assert "198.51.100.7" in changed["results"][0]["normalized_value"]
    assert query(limit=1).get_json() == page
    for mode in ("duplicates", "overlaps", "usage"):
        csv = query(analysis_type=mode, export="csv").data
        assert b"Analysis coverage" in csv
        workbook = load_workbook(io.BytesIO(query(analysis_type=mode, export="xlsx").data), read_only=True)
        assert workbook.sheetnames == [mode.title(), "Analysis Coverage"]
        if mode == "usage":
            assert len(list(workbook.active.values)) == 3
        workbook.close()


def _test_cert_pem(*, cn: str, days_before: int, days_after: int) -> str:
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=days_before))
        .not_valid_after(now + timedelta(days=days_after))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(f"{cn}.example.test")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def test_fortigate_identity_projection_certificates_and_references():
    from pathlib import Path

    base_conf = Path("tests/fixtures/fortigate/identity_authentication_full.conf").read_text(encoding="utf-8")
    valid_pem = _test_cert_pem(cn="valid.example", days_before=-10, days_after=90)
    expiring_pem = _test_cert_pem(cn="expiring.example", days_before=-10, days_after=10)
    expired_pem = _test_cert_pem(cn="expired.example", days_before=-40, days_after=-5)
    future_pem = _test_cert_pem(cn="future.example", days_before=10, days_after=90)
    source = (
        "#config-version=FG200F-7.4.6-FW-build2726-241205:opmode=0:vdom=0:user=admin\n"
        + base_conf
        + f"""
config user local
    edit "ldap_user"
        set type ldap
        set ldap-server "ldap"
        set two-factor fortitoken
        set fortitoken "FTK2111111111111"
        set passwd ENC SECRET_PASSWD_VALUE
    next
    edit "broken_ldap"
        set status disable
        set type ldap
        set ldap-server "missing_ldap"
        set two-factor disable
    next
end
config user fortitoken
    edit "FTK2111111111111"
        set status active
    next
end
config system accprofile
    edit "NetAdmin"
        set netgrp read-write
        set fwgrp read-write
        set sysgrp read
    next
end
config system admin
    edit "netadmin"
        set accprofile "NetAdmin"
        set remote-auth enable
        set remote-group "users"
        set trusthost1 192.168.10.0 255.255.255.0
        set password ENC ADMIN_SECRET_VALUE
    next
    edit "openadmin"
        set accprofile "super_admin"
        set trusthost1 0.0.0.0 0.0.0.0
    next
end
config firewall policy
    edit 1
        set name "allow_users"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
        set groups "users"
    next
end
config vpn certificate local
    edit "ValidCert"
        set certificate "{valid_pem.strip()}"
        set private-key "-----BEGIN RSA PRIVATE KEY-----\nNEVER_EXPOSE_KEY\n-----END RSA PRIVATE KEY-----"
    next
    edit "ExpiringCert"
        set certificate "{expiring_pem.strip()}"
    next
    edit "ExpiredCert"
        set certificate "{expired_pem.strip()}"
    next
    edit "FutureCert"
        set certificate "{future_pem.strip()}"
    next
    edit "MissingCert"
    next
end
"""
    )
    client = create_app({"TESTING": True}).test_client()
    base = {"source_vendor": "fortigate", "source": {"vendor": "fortigate", "source_text": source}}
    preview = client.post(
        "/api/preview",
        data={"source_vendor": "fortigate", "defer_details": "true", "file": (io.BytesIO(source.encode()), "fg.conf")},
    ).get_json()
    assert preview["success"] is True, preview
    assert "certificates" in preview["deferred_sections"]

    users = {row["name"]: row for row in preview["sections"]["local_users"]}
    assert users["ldap_user"]["authentication_summary"] == "LDAP · ldap"
    assert users["ldap_user"]["account_status"] == "Enabled"
    assert "7.4.6" in users["ldap_user"]["account_status_evidence"]
    assert users["ldap_user"]["mfa_summary"] == "FortiToken"
    assert users["broken_ldap"]["authentication_summary"] == "LDAP · Unresolved"
    assert users["broken_ldap"]["account_status"] == "Disabled"
    assert users["broken_ldap"]["mfa_summary"] == "Disabled"

    admins = {row["name"]: row for row in preview["sections"]["administrators"]}
    assert admins["netadmin"]["access_profile"] == "NetAdmin"
    assert admins["netadmin"]["access_profile_status"] == "Resolved"
    assert admins["netadmin"]["authentication_summary"] == "LDAP · ldap"
    assert admins["netadmin"]["trusted_hosts_summary"] == "Restricted"
    assert admins["netadmin"]["configured_trusted_hosts"] == ["192.168.10.0/24"]
    assert any(p["area"] == "Network" and p["configured_access"] == "Read / Write" for p in admins["netadmin"]["configured_permissions"])
    assert admins["openadmin"]["trusted_hosts_summary"] == "Unrestricted"

    # Secrets must never appear anywhere in preview JSON
    preview_text = str(preview)
    assert "SECRET_PASSWD_VALUE" not in preview_text
    assert "ADMIN_SECRET_VALUE" not in preview_text
    assert "NEVER_EXPOSE_KEY" not in preview_text

    # Deferred certificates section loads with X.509 metadata and validity statuses
    certs_resp = client.post(
        "/api/preview/section",
        json={**base, "section": "certificates"},
    )
    assert certs_resp.status_code == 200
    certs = {row["name"]: row for row in certs_resp.get_json()["rows"]}
    assert certs["ValidCert"]["certificate_status"] == "Within Validity Period"
    assert certs["ValidCert"]["common_name"] == "valid.example"
    assert certs["ValidCert"]["sha256_fingerprint"]
    assert certs["ExpiringCert"]["certificate_status"] == "Expiring Soon"
    assert certs["ExpiredCert"]["certificate_status"] == "Expired"
    assert certs["FutureCert"]["certificate_status"] == "Not Yet Valid"
    assert certs["MissingCert"]["certificate_status"] == "Unverified"
    assert "NEVER_EXPOSE_KEY" not in str(certs_resp.get_json())

    # On-demand identity references resolution
    group = next(row for row in preview["sections"]["user_groups"] if row["name"] == "users")
    assert group["identity_reference_count"] >= 2
    refs_resp = client.post(
        "/api/preview/section",
        json={
            **base,
            "section": "user_groups",
            "identity_object_id": group["object_id"],
        },
    )
    assert refs_resp.status_code == 200
    refs = refs_resp.get_json()
    assert any(dep["configured_name"] == "local" and dep["resolution_status"] == "Resolved" for dep in refs["dependencies"])
    assert any(con["section"] == "policies" for con in refs["consumers"])


def test_palo_alto_identity_projection_and_references():
    valid_pem = _test_cert_pem(cn="pan.example", days_before=-5, days_after=60)
    source = f"""<config>
  <shared>
    <certificate>
      <entry name="PanCert">
        <public-key>{valid_pem}</public-key>
        <private-key>PAN_PRIVATE_KEY_SECRET</private-key>
      </entry>
      <entry name="NoKeyCert" />
    </certificate>
    <server-profile>
      <ldap><entry name="Corp-LDAP"><server><entry name="dc1"><address>10.1.1.10</address></entry></server><bind-password>LDAP_BIND_SECRET</bind-password></entry></ldap>
      <mfa><entry name="Okta-MFA"><mfa-vendor-type>okta</mfa-vendor-type></entry></mfa>
    </server-profile>
    <authentication-profile>
      <entry name="Corp-Auth">
        <method><ldap><server-profile>Corp-LDAP</server-profile></ldap></method>
        <multi-factor-auth><mfa-enable>yes</mfa-enable><mfa-server-profile>Okta-MFA</mfa-server-profile></multi-factor-auth>
      </entry>
    </authentication-profile>
  </shared>
  <devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
    <local-user-database>
      <user><entry name="pan_user"><phash>PAN_PHASH_SECRET</phash><disabled>no</disabled></entry></user>
    </local-user-database>
  </entry></vsys></entry></devices>
  <mgt-config>
    <users>
      <entry name="secadmin">
        <authentication-profile>Corp-Auth</authentication-profile>
        <role-type>custom</role-type>
        <custom-admin-role>CustomSecRole</custom-admin-role>
      </entry>
    </users>
    <admin-role>
      <entry name="CustomSecRole">
        <role><device><webui><network>enable</network></webui></device></role>
      </entry>
    </admin-role>
  </mgt-config>
</config>"""
    client = create_app({"TESTING": True}).test_client()
    base = {"source_vendor": "palo_alto", "source": {"vendor": "palo_alto", "source_text": source}}
    preview = client.post(
        "/api/preview",
        data={"source_vendor": "palo_alto", "defer_details": "true", "file": (io.BytesIO(source.encode()), "pan.xml")},
    ).get_json()
    assert preview["success"] is True, preview

    users = {row["name"]: row for row in preview["sections"]["local_users"]}
    assert users["pan_user"]["authentication_summary"] == "Local Password"
    assert users["pan_user"]["account_status"] == "Enabled"

    profiles = {row["name"]: row for row in preview["sections"]["authentication_profiles"]}
    assert profiles["Corp-Auth"]["authentication_summary"] == "LDAP · Corp-LDAP"
    assert profiles["Corp-Auth"]["mfa_summary"] == "External"

    admins = {row["name"]: row for row in preview["sections"]["administrators"]}
    assert admins["secadmin"]["access_profile"] == "CustomSecRole"
    assert admins["secadmin"]["authentication_summary"] == "LDAP · Corp-LDAP"
    assert admins["secadmin"]["mfa_summary"] == "External"

    preview_text = str(preview)
    assert "PAN_PRIVATE_KEY_SECRET" not in preview_text
    assert "PAN_PHASH_SECRET" not in preview_text
    assert "LDAP_BIND_SECRET" not in preview_text

    certs_resp = client.post(
        "/api/preview/section",
        json={**base, "section": "certificates"},
    )
    certs = {row["name"]: row for row in certs_resp.get_json()["rows"]}
    assert certs["PanCert"]["certificate_status"] == "Within Validity Period"
    assert certs["PanCert"]["certificate_type"] == "Local"
    assert certs["NoKeyCert"]["certificate_status"] == "Unverified"
    assert "PAN_PRIVATE_KEY_SECRET" not in str(certs_resp.get_json())

    auth_prof = profiles["Corp-Auth"]
    refs_resp = client.post(
        "/api/preview/section",
        json={
            **base,
            "section": "authentication_profiles",
            "identity_object_id": auth_prof["object_id"],
        },
    )
    refs = refs_resp.get_json()
    assert any(dep["configured_name"] == "Corp-LDAP" and dep["resolution_status"] == "Resolved" for dep in refs["dependencies"])
    assert any(dep["configured_name"] == "Okta-MFA" and dep["resolution_status"] == "Resolved" for dep in refs["dependencies"])
    assert any(con["configured_name"] == "secadmin" for con in refs["consumers"])

