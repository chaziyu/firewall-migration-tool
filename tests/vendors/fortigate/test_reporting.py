from __future__ import annotations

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
    assert analysis.extracted.config.network.interfaces == []
    assert analysis.extracted.source_objects
    assert not hasattr(analysis.extracted, "canonical_ir")


def test_progressive_preview_reuses_source_coverage(monkeypatch):
    from fwmigrate.vendors.fortigate.reporting import context as reporting_context

    reporter = source_reporters.get("fortigate")
    analysis = reporter.analyze_source(SOURCE)
    classify = reporting_context.classify_source_evidence
    classifications = []

    def track(extracted, **kwargs):
        classifications.append(extracted)
        return classify(extracted, **kwargs)

    monkeypatch.setattr(reporting_context, "classify_source_evidence", track)
    initial = reporter.build_preview(analysis, defer_details=True)
    inventory = reporter.build_preview(analysis, detail_section="source_inventory")

    assert classifications == [analysis.extracted]
    assert initial["sections"]["source_inventory"] == []
    assert len(inventory["rows"]) == initial["summary"]["records"]


def test_fortigate_policy_deferral_preserves_nat_vdoms_and_fast_section_path(monkeypatch):
    from fwmigrate.vendors.fortigate.web_report import builder, objects

    source = """config vdom
    edit edge-vdom
        config firewall policy
            edit 7
                set name allow-web
                set srcintf port1
                set dstintf port2
                set srcaddr all
                set dstaddr all
                set service HTTP
                set schedule always
                set action accept
                set nat enable
            next
        end
    next
end
"""
    reporter = source_reporters.get("fortigate")
    analysis = reporter.analyze_source(source)
    full = reporter.build_preview(analysis, include_source_commands=False)

    def unexpected(*_args, **_kwargs):
        raise AssertionError("Unrelated builder should not run")

    monkeypatch.setattr(objects, "fortigate_address_references", unexpected)
    deferred = reporter.build_preview(analysis, include_source_commands=False, defer_details=True)
    assert deferred["sections"]["policies"] == []
    assert deferred["sections"]["nat"] == full["sections"]["nat"]
    assert deferred["summary"]["objects"]["policies"] == len(full["sections"]["policies"]) == 1
    assert deferred["summary"]["vdoms"] == ["edge-vdom"]
    assert deferred["summary"]["scopes"] == ["edge-vdom"]

    monkeypatch.setattr(builder, "build_object_sections", unexpected)
    monkeypatch.setattr(builder, "build_network_sections", unexpected)
    monkeypatch.setattr(builder, "build_vpn_sections", unexpected)
    monkeypatch.setattr(builder, "build_system_sections", unexpected)
    policies_only = reporter.build_preview(analysis, detail_section="policies", include_source_commands=False)
    assert policies_only["rows"] == full["sections"]["policies"]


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
    assert metrics.metadata["typed_object_count"] == 2
    assert metrics.metadata["validation_issue_count"] == len(analysis.validation.issues)
    assert {stage.stage for stage in metrics.stages} >= {
        "fortigate_parse",
        "fortigate_extraction",
        "fortigate_derived_views",
        "fortigate_validation",
    }
    assert "fg-report" not in str(metrics.as_dict())


def test_fortigate_typed_and_source_extraction_share_edit_evaluation(monkeypatch):
    import fwmigrate.vendors.fortigate.extraction.evaluation as evaluation

    calls = []
    original = evaluation._evaluate_section_commands

    def counted(section_path, commands):
        calls.append(section_path)
        return original(section_path, commands)

    monkeypatch.setattr(evaluation, "_evaluate_section_commands", counted)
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
    assert "Source Inventory" in workbooks[ExcelExportProfile.FULL].sheetnames
    assert "Source Inventory" not in workbooks[ExcelExportProfile.FAST].sheetnames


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



from fwmigrate.vendors.fortigate.derived import build_derived_views
from fwmigrate.vendors.fortigate.extraction.coverage import build_typed_source_inventory
from fwmigrate.vendors.fortigate.model.objects.address import FGMulticastAddress
from fwmigrate.vendors.fortigate.model.firewall.multicast import FGMulticastPolicy
from fwmigrate.vendors.fortigate.model.identity.fsso import FGFSSOServer
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.identity.fsso import FGFSSOGroup
from fwmigrate.vendors.fortigate.model.identity.user import FGUserGroup


def test_fsso_groups_extract_and_link_within_vdom_and_report_to_excel():
    source = '''config user fsso
 edit dc
  set server 192.0.2.10
 next
end
config user adgrp
 edit stream-users
  set id 4
  set server-name dc
  set connector-source polling
 next
 edit stream-users
  set id 8
  set server-name dc
  set custom-safe-field retained
 next
 edit missing-server
  set server-name absent
 next
end
config user group
 edit staff
  set group-type fsso
  set member stream-users
 next
 edit local-staff
  set member alice
 next
end
config firewall policy
 edit 12
  set groups staff
 next
end
'''
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    config = analysis.extracted.config
    assert len(config.identity.fsso_groups) == 2
    group = config.identity.fsso_groups[0]
    assert (group.id, group.server_name, group.connector_source) == (8, "dc", "polling")
    assert group.raw_extra["custom-safe-field"] == "retained"
    row = reporter.build_preview(analysis)["sections"]["fsso_groups"][0]
    assert reporter.build_preview(analysis)["summary"]["objects"]["fsso_groups"] == 2
    assert row["server_resolution"] == "Resolved"
    assert row["user_groups"] == ["staff"]
    assert row["policy_ids"] == [12]
    assert reporter.build_preview(analysis)["sections"]["fsso_groups"][1]["server_resolution"] == "Missing"

    inventory = build_typed_source_inventory(config)
    assert len(inventory["user adgrp"]) == 2
    for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        output.seek(0)
        workbook = load_workbook(output, read_only=True, data_only=True)
        assert any("stream-users" in str(row) for row in workbook["FSSO Groups"].values)
        workbook.close()


def test_fsso_resolution_and_multicast_references_are_vdom_and_family_scoped():
    config = FortiGateConfig(
        identity={
            "fsso_servers": [FGFSSOServer(name="dc", vdom="root"), FGFSSOServer(name="dc", vdom="blue")],
            "fsso_groups": [
                FGFSSOGroup(name="team", vdom="root", server_name="dc"),
                FGFSSOGroup(name="team", vdom="blue", server_name="dc"),
                FGFSSOGroup(name="cross", vdom="green", server_name="dc"),
            ],
            "user_groups": [FGUserGroup(name="staff", vdom="root", members=["team", "alice"])],
        },
        objects={
            "multicast_addresses": [
                FGMulticastAddress(name="stream", vdom="root", family="ipv4", start_ip="239.1.1.1", end_ip="239.1.1.5"),
                FGMulticastAddress(name="stream", vdom="root", family="ipv6", ip6="ff3e::/32"),
            ],
        },
        firewall={
            "multicast_policies": [
                FGMulticastPolicy(policy_id=9, vdom="root", srcaddr=["all"], dstaddr=["stream"]),
                FGMulticastPolicy(policy_id=9, vdom="blue", srcaddr=["all"], dstaddr=["stream"]),
            ],
        },
    )
    derived = build_derived_views(config)
    assert [item.server_resolution for item in derived.fsso_group_evidence] == ["Resolved", "Resolved", "Missing"]
    assert [item.user_groups for item in derived.fsso_group_evidence] == [("staff",), (), ()]
    assert derived.multicast_policy_references[("root", 9)]["dstaddr"] == (("stream", "Resolved"),)
    assert derived.multicast_policy_references[("blue", 9)]["dstaddr"] == (("stream", "Missing"),)


def test_webfilter_parent_settings_preserve_known_unknown_and_unset_fields():
    source = '''config webfilter profile
 edit populated
  config ftgd-wf
   set options error-allow
   set ovrd allow
   set exempt-quota 12
   set rate-image-urls 9
   set category-override "untyped-safe"
   unset exempt-quota
  end
 next
 edit empty
  config ftgd-wf
  end
 next
 edit filter-only
  config ftgd-wf
   config filters
    edit 1
     set category 10
     set action block
    next
   end
  end
 next
 edit missing
 next
end
'''
    analysis = FortiGateSourceReporter().analyze_source(source)
    profiles = {item.name: item for item in analysis.extracted.config.security.web_filter_profiles}
    settings = profiles["populated"].ftgd_wf
    assert settings is not None
    assert settings.options == ["error-allow"]
    assert settings.overrides == ["allow"]
    assert settings.exempt_quota is None
    assert "exempt_quota" not in settings.explicit_fields
    assert settings.rate_image_urls == 9
    assert settings.raw_extra["category-override"] == "untyped-safe"
    assert profiles["empty"].ftgd_wf is not None
    assert profiles["filter-only"].ftgd_filters[0].category == 10
    assert profiles["missing"].ftgd_wf is None
    rows = FortiGateSourceReporter().build_preview(analysis)["sections"]["webfilter_profiles"]
    coverage = build_typed_source_inventory(analysis.extracted.config)
    assert len(coverage["webfilter profile ftgd-wf"]) == 3
    assert len(coverage["webfilter profile ftgd-wf filters"]) == 1
    row = next(item for item in rows if item["name"] == "populated")
    assert row["ftgd_wf_rate_image_urls"] == 9
    assert row["ftgd_wf_options"] == ["error-allow"]


def test_multicast_extraction_coverage_and_scoped_selector_resolution():
    source = '''config firewall address
 edit source
  set subnet 192.0.2.1 255.255.255.255
 next
end
config firewall multicast-address
 edit stream
  set start-ip 239.1.1.1
  set end-ip 239.1.1.9
 next
end
config firewall multicast-address6
 edit stream
  set ip6 ff3e::/32
 next
end
config firewall multicast-policy
 edit 4
  set srcaddr source
  set dstaddr stream
 next
 edit 4
  set srcaddr all
  set dstaddr missing
 next
 edit 5
  set srcaddr source
  set dstaddr stream
 next
end
'''
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    config = analysis.extracted.config
    inventory = build_typed_source_inventory(config)
    assert len([item for item in inventory["firewall multicast-address"]]) == 1
    assert len([item for item in inventory["firewall multicast-address6"]]) == 1
    assert len(config.firewall.multicast_policies) == 2
    derived = analysis.derived
    relations = derived.multicast_policy_references[("root", 4)]
    assert relations["srcaddr"] == (("all", "Resolved"),)
    assert relations["dstaddr"] == (("missing", "Missing"),)
    resolved = derived.multicast_policy_references[("root", 5)]
    assert resolved["srcaddr"] == (("source", "Resolved"),)
    assert resolved["dstaddr"] == (("stream", "Resolved"),)
    for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        output.seek(0)
        workbook = load_workbook(output, read_only=True, data_only=True)
        assert any("239.1.1.1" in str(row) for row in workbook["Multicast Addresses"].values)
        assert any("missing" in str(row) for row in workbook["Multicast Policies"].values)
        workbook.close()

def test_fsso_directory_presentation_is_shared_by_preview_and_excel():
    source = """config user fsso
 edit dc
  set server 192.0.2.10
 next
end
config user adgrp
 edit "CN=Team,OU=Security,DC=Example,DC=Org"
  set server-name dc
 next
 edit "CN=Team,OU=Other,DC=Example,DC=Org"
  set server-name dc
 next
 edit "plain-group"
  set server-name dc
 next
end
"""
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    rows = reporter.build_preview(analysis)["sections"]["fsso_groups"]
    assert len(rows) == 3
    assert rows[0]["directory_group_name"] == rows[1]["directory_group_name"] == "Team"
    assert rows[0]["name"] != rows[1]["name"]
    assert rows[0]["directory_location"] == "Security"
    assert rows[1]["directory_location"] == "Other"
    assert rows[0]["directory_domain"] == "example.org"
    assert rows[0]["directory_policy_count"] == 0
    assert rows[2]["directory_group_name"] == "plain-group"
    assert rows[2]["directory_domain"] is None
    for profile in (ExcelExportProfile.FULL, ExcelExportProfile.FAST):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        output.seek(0)
        workbook = load_workbook(output, read_only=True, data_only=True)
        records = iter(workbook["FSSO Groups"].iter_rows(min_row=3, values_only=True))
        headers = next(records)
        exported = {record[headers.index("Distinguished Name / Identifier")]: dict(zip(headers, record)) for record in records}
        for row in rows:
            record = exported[row["name"]]
            assert record["Group Name"] == row["directory_group_name"]
            assert (record["Directory Location"] or None) == row["directory_location"]
            assert (record["Domain"] or None) == row["directory_domain"]
            assert record["FSSO Agent"] == row["server_name"]
            assert record["Policy References"] == row["directory_policy_count"]
        workbook.close()
