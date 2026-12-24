import io
import json

from openpyxl import load_workbook

from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.conversion.fortigate_to_palo_alto.coverage import build_migration_coverage


def test_antivirus_settings_preserve_explicit_scope_and_report():
    source = '''config vdom
 edit branch
  config antivirus settings
   set machine-learning-detection monitor
   set grayware disable
   set future-setting retained
   unset cache-infected-result
  end
 next
end
'''
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source(source)
    item = result.extracted.config.antivirus_settings[0]
    assert (item.vdom, item.machine_learning_detection, item.grayware) == ("branch", "monitor", "disable")
    assert item.raw_extra["future-setting"] == "retained"
    assert "cache-infected-result" in item.unset_fields
    report = reporter.build_preview(result)
    assert report["sections"]["antivirus_settings"][0]["grayware"] == "disable"
    output = io.BytesIO()
    reporter.export_excel(result, output)
    output.seek(0)
    book = load_workbook(output, data_only=True)
    assert any(cell.value == "monitor" for row in book["Antivirus Settings"].iter_rows(min_row=4) for cell in row)


def test_repeated_antivirus_settings_merge_without_crossing_scope():
    source = '''config vdom
 edit one
  config antivirus settings
   set grayware enable
  end
  config antivirus settings
   set machine-learning-detection monitor
   unset grayware
  end
 next
 edit two
  config antivirus settings
   set grayware disable
  end
 next
end
'''
    config = FortiGateSourceReporter().analyze_source(source).extracted.config
    one, two = config.antivirus_settings
    assert one.grayware is None and "grayware" in one.unset_fields
    assert one.machine_learning_detection == "monitor" and two.grayware == "disable"


def test_sip_children_merge_with_unset_and_unknown_evidence():
    source = '''config voip profile
 edit voice
  config sip
   set malformed-header-via discard
   set future-feature enable
  end
 next
 edit voice
  config sip
   set malformed-header-via pass
   set malformed-request-line discard
   unset status
  end
 next
end
'''
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source(source)
    assert len(result.extracted.config.voip_profiles) == 1
    sip = result.extracted.config.voip_profiles[0].sip
    assert sip.values["malformed-header-via"] == "pass"
    assert "status" in sip.unset_fields and sip.raw_extra["future-feature"] == "enable"
    report = reporter.build_preview(result)
    assert report["sections"]["voip_profiles"][0]["sip"]["values"]["malformed_header_via"] == "pass"


def test_ipam_pools_rules_and_missing_reference():
    source = '''config system ipam
 config pools
  edit lan
   set subnet 192.0.2.0 255.255.255.0
   config exclude
    edit 1
     set exclude-subnet 192.0.2.0 255.255.255.128
    next
   end
  next
 end
 config rules
  edit branch
   set interface "port*"
   set pool lan
  next
  edit missing
   set pool absent
  next
 end
end
'''
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source(source)
    ipam = result.extracted.config.system_ipam[0]
    assert len(ipam.pools[0].exclusions) == 1 and ipam.rules[0].interface == ["port*"]
    rows = reporter.build_preview(result)["sections"]["system_ipam"][0]["rules"]
    assert rows[0]["pool_resolution"] == "MATCHED"
    assert "backup may be incomplete" in rows[1]["pool_resolution"]


def test_switch_policies_report_unresolved_references_without_guessing():
    source = '''config switch-controller security-policy 802-1X
 edit access
  set user-group missing
  set guest-vlan guest
  set mac-auth-bypass enable
 next
end
config switch-controller security-policy local-access
 edit admin
  set mgmt-allowaccess https ssh
 next
end
'''
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source(source)
    assert result.extracted.config.switch_local_access_policies[0].mgmt_allowaccess == ["https", "ssh"]
    row = reporter.build_preview(result)["sections"]["switch_8021x_policies"][0]
    assert "backup may be incomplete" in row["reference_resolution"]["user_groups"]["missing"]
    assert "backup may be incomplete" in row["reference_resolution"]["vlans"]["guest"]


def test_proxy_address_and_nested_waf_are_retained():
    source = '''config firewall proxy-address
 edit example
  set type host-regex
  set host-regex "example.*"
 next
end
config firewall proxy-policy
 edit 1
  set dstaddr example
 next
end
config waf profile
 edit web
  config signature
   set disabled-signature 100
   config main-class
    config 100000000
     set action block
     set future-setting preserve
    end
   end
  end
  config constraint
   config method
    set action block
   end
  end
 next
end
'''
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source(source)
    assert result.extracted.config.proxy_addresses[0].host_regex == "example.*"
    children = {item.source_path: item for item in result.extracted.config.waf_profiles[0].children}
    assert children["waf profile constraint method"].values["action"] == "block"
    assert children["waf profile signature main-class 100000000"].raw_extra["future-setting"] == "preserve"
    statuses = {o.source_path: status for o, status in zip(result.extracted.source_objects, result.source_coverage[0])}
    assert statuses["waf profile constraint method"] == "TYPED"
    report = reporter.build_preview(result)
    assert len(report["sections"]["waf_profiles"][0]["children"]) == 3
    assert report["sections"]["proxy_policies"][0]["address_resolution"]["dstaddr"]["example"] == "Resolved"


def test_proxy_references_are_scoped_and_cross_family_ambiguity_is_reported():
    source = '''config vdom
 edit branch
  config firewall proxy-address
   edit same
    set type host-regex
    set host-regex example.*
   next
  end
  config firewall address
   edit same
    set subnet 192.0.2.0 255.255.255.0
   next
  end
  config firewall proxy-policy
   edit 1
    set dstaddr same
   next
  end
 next
 edit other
  config firewall proxy-policy
   edit 1
    set dstaddr same
   next
  end
 next
end
'''
    report = FortiGateSourceReporter()
    rows = report.build_preview(report.analyze_source(source))["sections"]["proxy_policies"]
    assert rows[0]["address_resolution"]["dstaddr"]["same"] == "Ambiguous"
    assert "backup may be incomplete" in rows[1]["address_resolution"]["dstaddr"]["same"]


def test_waf_children_merge_repeated_edits_and_stay_scoped():
    source = '''config vdom
 edit first
  config waf profile
   edit web
    config constraint
     config method
      set action block
     end
    end
   next
   edit web
    config constraint
     config method
      set action allow
     end
    end
   next
  end
 next
 edit second
  config waf profile
   edit web
    config constraint
     config method
      set action block
     end
    end
   next
  end
 next
end
'''
    profiles = FortiGateSourceReporter().analyze_source(source).extracted.config.waf_profiles
    assert len(profiles) == 2
    assert profiles[0].children[0].values["action"] == "allow"
    assert profiles[1].children[0].values["action"] == "block"


def test_unknown_child_secrets_are_redacted_in_models_preview_and_excel():
    source = '''config waf profile
 edit web
  config signature
   set password SYNTHETIC_SECRET_MARKER
  end
 next
end
'''
    reporter = FortiGateSourceReporter()
    result = reporter.analyze_source(source)
    assert "SYNTHETIC_SECRET_MARKER" not in result.extracted.config.model_dump_json()
    assert "SYNTHETIC_SECRET_MARKER" not in json.dumps(reporter.build_preview(result))
    output = io.BytesIO()
    reporter.export_excel(result, output)
    output.seek(0)
    book = load_workbook(output, data_only=True)
    assert all("SYNTHETIC_SECRET_MARKER" not in str(cell.value) for sheet in book for row in sheet for cell in row)


def test_typed_report_only_sections_still_require_migration_review():
    source = '''config antivirus settings
 set grayware disable
end
config system ipam
 config pools
  edit pool
   set subnet 192.0.2.0 255.255.255.0
   config exclude
    edit 1
     set exclude-subnet 192.0.2.0 255.255.255.128
    next
   end
  next
 end
 config rules
  edit rule
   set pool pool
  next
 end
end
config voip profile
 edit voice
  config sip
   set malformed-request-line discard
  end
 next
end
config switch-controller security-policy 802-1X
 edit access
  set mac-auth-bypass enable
 next
end
config switch-controller security-policy local-access
 edit admin
  set mgmt-allowaccess https
 next
end
config firewall proxy-address
 edit proxy
  set type host-regex
  set host-regex example.*
 next
end
config waf profile
 edit waf
  config constraint
   config method
    set action block
   end
  end
 next
end
'''
    analysis = FortiGateSourceReporter().analyze_source(source)
    coverage = build_migration_coverage(analysis.extracted.config, source_inventory=analysis.extracted.source_objects)
    paths = {item["source_path"] for item in coverage["unplanned"] if item["family"] == "source_sections"}
    assert {"antivirus settings", "voip profile sip", "system ipam pools", "system ipam pools exclude", "system ipam rules", "switch-controller security-policy 802-1X", "switch-controller security-policy local-access", "firewall proxy-address", "waf profile constraint method"} <= paths
    assert not coverage["complete"]
