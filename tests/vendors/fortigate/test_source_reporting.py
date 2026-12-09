import io

from openpyxl import load_workbook

from fwmigrate.source_reporting import ExcelExportProfile, source_reporters
from fwmigrate.source_reporting.metrics import SourceReportMetrics
from fwmigrate.web import create_app
from fwmigrate.vendors.fortigate.source_report import (
    FortiGateSourceReporter,
    FortiGateSourceResult,
)


SOURCE = """config system global
    set hostname fg-report
end
config vdom
    edit root
        config firewall address
            edit web
                set subnet 192.0.2.10 255.255.255.255
            next
        end
    next
end
"""

UNSUPPORTED_SOURCE = """config firewall unsupported-section
    edit source-only
        set unsupported-setting preserve-me
    next
end
"""


def test_fortigate_reporter_is_registered_and_keeps_analysis_opaque():
    reporter = source_reporters.get("FORTIGATE")

    assert isinstance(reporter, FortiGateSourceReporter)
    analysis = reporter.analyze_source(SOURCE)
    assert isinstance(analysis, FortiGateSourceResult)
    assert analysis.extracted.config.interfaces == []
    assert analysis.extracted.source_objects
    assert not hasattr(analysis.extracted, "canonical_ir")


def test_progressive_preview_reuses_source_coverage(monkeypatch):
    from fwmigrate.vendors.fortigate import web_report

    reporter = source_reporters.get("fortigate")
    analysis = reporter.analyze_source(SOURCE)
    classify = web_report.classify_source_evidence
    classifications = []

    def track(extracted):
        classifications.append(extracted)
        return classify(extracted)

    monkeypatch.setattr(web_report, "classify_source_evidence", track)
    initial = reporter.build_preview(analysis, defer_details=True)
    inventory = reporter.build_preview(analysis, detail_section="source_inventory")

    assert classifications == [analysis.extracted]
    assert initial["sections"]["source_inventory"] == []
    assert len(inventory["rows"]) == initial["summary"]["records"]


def test_source_preview_exposes_sla_resolution_dos_state_and_referenced_catalog_only():
    source = '''config system sdwan
    config health-check
        edit probe
            config sla
                edit 1
                    set latency-threshold 60
                next
            end
        next
    end
    config service
        edit 4
            config sla
                edit probe
                    set id 1
                next
            end
        next
    end
end
config firewall DoS-policy
    edit 7
        config anomaly
            edit tcp_syn_flood
                set status enable
                set action block
            next
        end
    next
    edit 8
    next
end
config firewall internet-service-name
    edit Referenced
        set internet-service-id 88
    next
    edit Unused
        set internet-service-id 99
    next
end
config firewall shaper traffic-shaper
    edit forwarded
        set maximum-bandwidth 500
        set bandwidth-unit mbps
    next
end
config firewall shaping-policy
    edit 3
        set traffic-shaper forwarded
        set traffic-shaper-reverse missing-shaper
    next
end
config firewall policy
    edit 12
        set internet-service enable
        set internet-service-name Referenced
    next
end
'''
    reporter = source_reporters.get("fortigate")
    analysis = reporter.analyze_source(source)
    preview = reporter.build_preview(analysis)
    sdwan = preview["sections"]["sdwan"][0]
    service_sla = sdwan["services"][0]["sla"][0]
    assert service_sla["resolution_status"] == "Resolved"
    assert service_sla["target"]["latency_threshold"] == 60
    assert len(sdwan["health_checks"]) == 1
    assert preview["sections"]["dos_policy_anomalies"][0]["action_review"] == "Explicit block"
    assert preview["sections"]["dos_policy_anomalies"][1]["anomaly"] is None
    assert [row["name"] for row in preview["sections"]["internet_service_names"]] == ["Referenced"]
    assert preview["sections"]["policies"][0]["internet_service_catalog"][0]["internet_service_id"] == 88
    shaping = preview["sections"]["shaping_policies"][0]
    assert shaping["forward_maximum_bandwidth"] == 500
    assert shaping["forward_bandwidth_unit"] == "mbps"
    assert "missing-shaper (Missing)" in shaping["reference_status"]


def test_fortigate_metrics_are_detailed_without_source_values():
    metrics = SourceReportMetrics()
    analysis = source_reporters.get("fortigate").analyze_source(SOURCE, metrics=metrics)

    assert analysis.extracted.source_objects
    assert metrics.metadata["source_byte_count"] == len(SOURCE.encode())
    assert metrics.metadata["section_index_entries"] >= 1
    assert metrics.metadata["source_object_count"] == len(analysis.extracted.source_objects)
    assert metrics.metadata["typed_object_count"] == 1
    assert metrics.metadata["validation_issue_count"] == len(analysis.validation.issues)
    assert {stage.stage for stage in metrics.stages} >= {
        "fortigate_parse",
        "fortigate_extraction",
        "fortigate_derived_views",
        "fortigate_validation",
    }
    assert "fg-report" not in str(metrics.as_dict())


def test_fortigate_typed_and_source_extraction_share_edit_evaluation(monkeypatch):
    import fwmigrate.vendors.fortigate.extraction.common as common

    calls = []
    original = common._evaluate_section_commands

    def counted(section_path, commands):
        calls.append(section_path)
        return original(section_path, commands)

    monkeypatch.setattr(common, "_evaluate_section_commands", counted)
    source_reporters.get("fortigate").analyze_source(SOURCE)

    assert calls.count("firewall address") == 1




def test_fortigate_reporter_builds_preview_and_excel():
    reporter = source_reporters.get("fortigate")
    analysis = reporter.analyze_source(SOURCE)

    preview = reporter.build_preview(analysis)
    assert preview["summary"]["objects"]["addresses"] == 1

    output = io.BytesIO()
    reporter.export_excel(analysis, output)
    workbook = load_workbook(io.BytesIO(output.getvalue()), read_only=True)
    assert "Summary" in workbook.sheetnames
    assert "Addresses" in workbook.sheetnames


def test_fortigate_reporter_passes_requested_excel_profile(monkeypatch):
    reporter = source_reporters.get("fortigate")
    analysis = reporter.analyze_source(SOURCE)
    captured = {}

    def fake_export_excel(**kwargs):
        captured["profile"] = kwargs["profile"]

    monkeypatch.setattr("fwmigrate.vendors.fortigate.export.export_excel", fake_export_excel)
    reporter.export_excel(analysis, io.BytesIO(), profile=ExcelExportProfile.FAST)

    assert captured["profile"] is ExcelExportProfile.FAST


def test_fortigate_reporter_defaults_to_full_excel_profile(monkeypatch):
    reporter = source_reporters.get("fortigate")
    analysis = reporter.analyze_source(SOURCE)
    captured = {}

    def fake_export_excel(**kwargs):
        captured["profile"] = kwargs["profile"]

    monkeypatch.setattr("fwmigrate.vendors.fortigate.export.export_excel", fake_export_excel)
    reporter.export_excel(analysis, io.BytesIO())

    assert captured["profile"] is ExcelExportProfile.FULL


def test_fortigate_full_and_fast_profiles_keep_their_workbook_contracts():
    reporter = source_reporters.get("fortigate")
    analysis = reporter.analyze_source(SOURCE)

    workbooks = {}
    for profile in ExcelExportProfile:
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        workbooks[profile] = load_workbook(io.BytesIO(output.getvalue()))

    assert workbooks[ExcelExportProfile.FULL]["Addresses"]["A1"].value == "Addresses"
    assert workbooks[ExcelExportProfile.FAST]["Addresses"]["A1"].value == "Addresses"
    assert workbooks[ExcelExportProfile.FAST]["Addresses"]["A1"].has_style
    assert "FortiGate Source Inventory" in workbooks[ExcelExportProfile.FULL].sheetnames
    assert "FortiGate Source Inventory" not in workbooks[ExcelExportProfile.FAST].sheetnames


def test_shared_web_host_uses_fortigate_reporter_for_preview_and_excel():
    client = create_app({"TESTING": True}).test_client()
    preview = client.post(
        "/api/preview",
        data={
            "source_vendor": "fortigate",
            "file": (io.BytesIO(SOURCE.encode()), "fortigate.conf"),
        },
        content_type="multipart/form-data",
    )

    assert preview.status_code == 200
    preview_payload = preview.get_json()
    assert preview_payload["summary"]["objects"]["addresses"] == 1
    assert preview_payload["source_evidence"]

    metrics_response = client.post(
        "/api/preview",
        data={
            "source_vendor": "fortigate",
            "collect_metrics": "1",
            "file": (io.BytesIO((SOURCE + "# metrics-only source\n").encode()), "fortigate-metrics.conf"),
        },
        content_type="multipart/form-data",
    )
    diagnostics = metrics_response.get_json()["diagnostics"]["metrics"]
    assert diagnostics["total_duration_ms"] > 0

    workbook = client.post(
        "/api/extract/excel",
        data={
            "source_vendor": "fortigate",
            "source": __import__("json").dumps(preview_payload["source_evidence"]),
        },
    )
    assert workbook.status_code == 200
    assert workbook.mimetype == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def test_fast_preview_export_reconstructs_analysis(monkeypatch):
    client = create_app({"TESTING": True}).test_client()
    preview = client.post(
        "/api/preview",
        data={
            "source_vendor": "fortigate",
            "file": (io.BytesIO(SOURCE.encode()), "fortigate.conf"),
        },
        content_type="multipart/form-data",
    )
    preview_id = preview.get_json()["source_evidence"]

    workbook = client.post(
        "/api/extract/excel",
        data={"source_vendor": "fortigate", "source": __import__("json").dumps(preview_id), "excel_profile": "fast"},
    )

    assert workbook.status_code == 200


def test_full_preview_export_reconstructs_analysis(monkeypatch):
    client = create_app({"TESTING": True}).test_client()
    preview = client.post(
        "/api/preview",
        data={
            "source_vendor": "fortigate",
            "file": (io.BytesIO(SOURCE.encode()), "fortigate.conf"),
        },
        content_type="multipart/form-data",
    )
    preview_id = preview.get_json()["source_evidence"]

    workbook = client.post(
        "/api/extract/excel",
        data={"source_vendor": "fortigate", "source": __import__("json").dumps(preview_id), "excel_profile": "full"},
    )

    assert workbook.status_code == 200


def test_data_only_excel_profile_is_rejected():
    response = create_app({"TESTING": True}).test_client().post(
        "/api/extract/excel",
        json={"source_vendor": "fortigate", "excel_profile": "data_only"},
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "excel_profile must be one of: fast, full"


def test_fortigate_web_upload_handles_vdom_config_and_downloads_workbook():
    client = create_app({"TESTING": True}).test_client()

    response = client.post(
        "/api/preview",
        data={"file": (io.BytesIO(SOURCE.encode()), "vdom.conf")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    assert response.get_json()["summary"]["top_level_sections"] == 2


def test_fortigate_web_rejects_invalid_input():
    client = create_app({"TESTING": True}).test_client()

    response = client.post(
        "/api/preview",
        data={"file": (io.BytesIO(b"\xff\xfe"), "invalid.conf")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 400
    assert response.get_json()["stage"] == "decode"


def test_fortigate_unsupported_source_is_preserved_without_failing_preview():
    client = create_app({"TESTING": True}).test_client()
    response = client.post(
        "/api/preview",
        data={"file": (io.BytesIO(UNSUPPORTED_SOURCE.encode()), "unsupported.conf")},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    assert response.get_json()["summary"]["top_level_sections"] == 1












