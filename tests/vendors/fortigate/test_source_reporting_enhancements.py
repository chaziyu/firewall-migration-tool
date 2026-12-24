from __future__ import annotations

import io

from openpyxl import load_workbook

from fwmigrate.source_reporting import ExcelExportProfile
from fwmigrate.vendors.fortigate.derived import build_derived_views
from fwmigrate.vendors.fortigate.extraction.coverage import build_typed_source_inventory
from fwmigrate.vendors.fortigate.model.multicast import FGMulticastAddress, FGMulticastPolicy
from fwmigrate.vendors.fortigate.model.selected_sections import FGFSSOServer
from fwmigrate.vendors.fortigate.model.source import FGConfig
from fwmigrate.vendors.fortigate.model.user import FGFSSOGroup, FGUserGroup
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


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
    assert len(config.fsso_groups) == 2
    group = config.fsso_groups[0]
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
    config = FGConfig(
        fsso_servers=[FGFSSOServer(name="dc", vdom="root"), FGFSSOServer(name="dc", vdom="blue")],
        fsso_groups=[
            FGFSSOGroup(name="team", vdom="root", server_name="dc"),
            FGFSSOGroup(name="team", vdom="blue", server_name="dc"),
            FGFSSOGroup(name="cross", vdom="green", server_name="dc"),
        ],
        user_groups=[FGUserGroup(name="staff", vdom="root", members=["team", "alice"])],
        multicast_addresses=[
            FGMulticastAddress(name="stream", vdom="root", family="ipv4", start_ip="239.1.1.1", end_ip="239.1.1.5"),
            FGMulticastAddress(name="stream", vdom="root", family="ipv6", ip6="ff3e::/32"),
        ],
        multicast_policies=[
            FGMulticastPolicy(policy_id=9, vdom="root", srcaddr=["all"], dstaddr=["stream"]),
            FGMulticastPolicy(policy_id=9, vdom="blue", srcaddr=["all"], dstaddr=["stream"]),
        ],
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
    profiles = {item.name: item for item in analysis.extracted.config.webfilter_profiles}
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
    assert len(config.multicast_policies) == 2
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
