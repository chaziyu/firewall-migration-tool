import io
import xml.etree.ElementTree as ET

import pytest
from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.collection_source import PANOSCollectedSourceSanitizer
from fwmigrate.vendors.palo_alto.source_accounting import build_source_accounting
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.xml_loader import load_pan_source


def test_collected_xml_sanitization_is_stable_and_preserves_object_names():
    source = '''<config><password>xml-secret</password><shared><address>
      <entry name="token object" token="attribute-secret"><ip-netmask>192.0.2.1</ip-netmask>
        <description>set password text-secret</description></entry>
    </address></shared></config>'''
    sanitizer = PANOSCollectedSourceSanitizer()
    safe = sanitizer.sanitize(source)
    assert sanitizer.sanitize(safe) == safe
    entry = ET.fromstring(safe).find('./shared/address/entry')
    assert entry.get('name') == 'token object'
    assert entry.get('token') == '[REDACTED]'
    assert all(secret not in safe for secret in ('xml-secret', 'attribute-secret', 'text-secret'))


def test_known_secret_classes_never_reach_source_or_report_surfaces():
    secrets = ("LOCAL-PASSWORD", "LOCAL-PHASH", "ADMIN-PASSWORD", "IPSEC-KEY", "PORTAL-PASSWORD", "PORTAL-PASSCODE", "GATEWAY-PASSWORD")
    source = """<config><shared>
      <local-user><entry name='local'><password>LOCAL-PASSWORD</password></entry></local-user>
      <local-user-database><user><entry name='hashed'><phash>LOCAL-PHASH</phash></entry></user></local-user-database>
      <mgt-config><users><entry name='admin'><password>ADMIN-PASSWORD</password></entry></users></mgt-config>
      <network><ipsec><entry name='vpn'><manual-key><key>IPSEC-KEY</key></manual-key></entry></ipsec>
        <global-protect><portal><entry name='portal'><client-config><entry name='client'>
          <authentication-override><cookie-encrypt-decrypt><password>PORTAL-PASSWORD</password></cookie-encrypt-decrypt></authentication-override>
          <agent-configuration><passcode>PORTAL-PASSCODE</passcode></agent-configuration>
        </entry></client-config></entry></portal>
        <gateway><entry name='gateway'><client-authentication><entry name='auth'><password>GATEWAY-PASSWORD</password></entry></client-authentication></entry></gateway></global-protect>
      </network>
    </shared></config>"""
    reporter = PaloAltoSourceReporter()
    result = reporter.analyze_source(source)
    preview = reporter.build_preview(result)
    output = io.BytesIO()
    reporter.export_excel(result, output)
    workbook = load_workbook(io.BytesIO(output.getvalue()), read_only=True, data_only=True)
    workbook_values = " ".join(str(cell.value) for sheet in workbook.worksheets for row in sheet.iter_rows() for cell in row)
    surfaces = (
        result.config.model_dump_json(), str(result.config.source_inventory), str(result.config.extraction_issues),
        str(result.derived), str(result.validation), str(preview), workbook_values,
    )
    assert all(secret not in " ".join(surfaces) for secret in secrets)
    assert result.config.identity.local_users[0].password_configured is True
    assert result.config.system.administrators[0].password_configured is True
    assert result.config.vpn.ipsec_tunnels[0].manual_key_configured is True


def test_unknown_password_leaf_is_redacted_end_to_end():
    secret = "pan-secret-regression"
    source = f"""<config><shared><address><entry name='x'><future-password>{secret}</future-password></entry></address>
      <network><sdwan><traffic-distribution-profile><entry name='bad'><future-password>{secret}</future-password><link><entry><weight><member>not-a-scalar</member></weight></entry></link></entry></traffic-distribution-profile></sdwan></network>
    </shared></config>"""
    reporter = PaloAltoSourceReporter()
    result = reporter.analyze_source(source)
    output = io.BytesIO()
    reporter.export_excel(result, output)
    workbook = load_workbook(io.BytesIO(output.getvalue()), read_only=True)
    values = " ".join(str(cell.value) for sheet in workbook.worksheets for row in sheet.iter_rows() for cell in row)
    assert secret not in str(result.config.model_dump()) + str(reporter.build_preview(result)) + values
    assert "[REDACTED]" in values


def test_pan_os_xml_rejects_dtd_and_entity_declarations_before_parsing():
    source = """<!DOCTYPE config [<!ENTITY leak SYSTEM "file:///etc/passwd">]>
<config><shared><address><entry name="x"><description>&leak;</description></entry></address></shared></config>"""

    with pytest.raises(ValueError, match="DTD/entity declarations"):
        load_pan_source(source)
    with pytest.raises(ValueError, match="DTD/entity declarations"):
        PANOSCollectedSourceSanitizer().sanitize(source)


@pytest.mark.parametrize('source', [
    '<config><outer><password>nested-secret</password><keep>value</keep></outer></config>',
    '<config><password>secret<broken></config>',
    '<config><password secret',
    '<config><entry password="attribute-secret',
    '<config><entry password="attribute-secret">untrusted</entry></config>',
])
def test_xml_secret_scanner_redacts_nested_and_malformed_content(source):
    from fwmigrate.sanitization.secret_redaction import sanitize_raw_text

    safe = sanitize_raw_text(source)
    assert 'secret' not in safe
    assert 'attribute-secret' not in safe
    assert sanitize_raw_text(safe) == safe


def test_xml_secret_scanner_handles_long_nested_and_repeated_delimiters():
    from fwmigrate.sanitization.secret_redaction import sanitize_raw_text

    source = '<config>' + '<container>' * 5_000 + '<password>long-secret' + ('</password>' * 2_000)
    safe = sanitize_raw_text(source)
    assert 'long-secret' not in safe
    assert '[REDACTED]' in safe
    assert sanitize_raw_text(safe) == safe


def test_safe_metadata_exceptions_are_scoped_scalar_and_do_not_exempt_credentials():
    source = """<config><shared><address><entry name="unknown">
      <password-label>OUT_OF_SCOPE_SENTINEL</password-label><public-key>UNKNOWN_KEY_SENTINEL</public-key>
      <auto-retrieve-passcode>UNKNOWN_PASSCODE_SENTINEL</auto-retrieve-passcode></entry></address>
      <certificate><entry name="bad"><public-key><private-key>NESTED_SENTINEL</private-key></public-key></entry></certificate>
      </shared><devices><entry name="fw"><vsys><entry name="vsys1"><global-protect>
      <global-protect-gateway><entry name="gateway"><client-auth><entry name="client">
      <auto-retrieve-passcode>INVALID_OPTION_SENTINEL</auto-retrieve-passcode>
      <password-label token="ATTRIBUTE_SENTINEL">Password prompt</password-label>
      <pre-shared-key><key>PSK_SENTINEL</key></pre-shared-key>
      </entry></client-auth></entry></global-protect-gateway></global-protect>
      </entry></vsys></entry></devices></config>"""
    sanitizer = PANOSCollectedSourceSanitizer()
    safe = sanitizer.sanitize(source)
    assert "SENTINEL" not in safe
    assert "Password prompt" in safe
    assert sanitizer.sanitize(safe) == safe
    from fwmigrate.vendors.palo_alto.sanitization import sanitize_panos_attributes

    attrs = {"password-label": {"password": "NESTED_SENTINEL"}, "auto_retrieve_passcode": "no",
             "save-user-credentials": "1", "private-key": "KEY_SENTINEL", "token": "TOKEN_SENTINEL",
             "pre_shared_key_configured": True}
    result = sanitize_panos_attributes(attrs)
    assert "SENTINEL" not in str(result)
    assert result["auto_retrieve_passcode"] == "no" and result["save-user-credentials"] == "1"
    assert result["pre_shared_key_configured"] is True
    assert sanitize_panos_attributes(result) == result


def test_security_profile_xml_reaches_typed_profile_group_and_rule():
    config = build_panos_config("""<config><shared>
      <profile-group><entry name='strict-profiles'><virus><member>av-default</member></virus></entry></profile-group>
      <rulebase><security><rules><entry name='allow-web'><profile-setting><group><member>strict-profiles</member></group></profile-setting><action>allow</action></entry></rules></security></rulebase>
    </shared></config>""")

    profile_group = config.security.security_profile_groups[0]
    rule = config.firewall.security_rules[0]
    assert profile_group.name == "strict-profiles"
    assert profile_group.antivirus == ["av-default"]
    assert rule.name == "allow-web"
    assert rule.profile_setting.groups == ["strict-profiles"]
    assert rule.action == "allow"


def test_security_profile_unknown_source_is_retained_separately():
    config = build_panos_config("<config><shared><profile-group><entry name='strict'><future-setting>retain-me</future-setting></entry></profile-group></shared></config>")
    assert config.security.security_profile_groups[0].raw_extra["future-setting"] == "retain-me"


def test_vulnerability_block_ip_and_exempt_ips_are_extracted_explicitly():
    config = build_panos_config("""<config><shared><profiles><vulnerability><entry name='vulnerability-main'>
      <rules><entry name='block-threat'><threat-name>critical-threat</threat-name><vendor-id><member>123</member></vendor-id><severity><member>critical</member></severity><action><block-ip><track-by>source</track-by><duration>3600</duration><future-action>retain-me</future-action></block-ip></action><future-rule-field>retain-rule</future-rule-field></entry><entry name='reset-threat'><action><reset-both/></action></entry></rules>
      <exceptions><entry name='allow-known'><action><block-ip><track-by>source-and-destination</track-by><duration>60</duration></block-ip></action><exempt-ips><member>192.0.2.10</member><member>192.0.2.11</member></exempt-ips></entry></exceptions>
    </entry></vulnerability></profiles></shared></config>""")

    profile = config.security.vulnerability_profiles[0]
    rule = profile.rules[0]
    exception = profile.exceptions[0]
    assert (rule.block_ip.track_by, rule.block_ip.duration) == ("source", "3600")
    assert (rule.vendor_ids, rule.severities, rule.action) == (["123"], ["critical"], "block-ip")
    assert {"vendor_ids", "severities", "action", "block_ip"} <= rule.explicit_fields
    assert profile.rules[1].action == "reset-both"
    assert rule.block_ip.raw_extra["future-action"] == "retain-me"
    assert rule.raw_extra["future-rule-field"] == "retain-rule"
    assert (exception.block_ip.track_by, exception.block_ip.duration) == ("source-and-destination", "60")
    assert exception.exempt_ips == ["192.0.2.10", "192.0.2.11"]


def test_vulnerability_missing_and_empty_nested_sections_preserve_source_presence():
    config = build_panos_config("""<config><shared><profiles><vulnerability>
      <entry name='missing'/><entry name='empty'><rules/><exceptions/></entry>
    </vulnerability></profiles></shared></config>""")

    missing, empty = config.security.vulnerability_profiles
    assert missing.rules is None
    assert missing.exceptions is None
    assert "rules" not in missing.explicit_fields
    assert "exceptions" not in missing.explicit_fields
    assert empty.rules == []
    assert empty.exceptions == []
    assert {"rules", "exceptions"} <= empty.explicit_fields


def test_url_filtering_inline_categories_are_typed_and_registered_as_scalars():
    config = build_panos_config("""<config><shared><profiles><url-filtering>
      <entry name='local'><local-inline-cat>local-category</local-inline-cat></entry>
      <entry name='cloud'><cloud-inline-cat>cloud-category</cloud-inline-cat></entry>
      <entry name='missing'/>
    </url-filtering></profiles></shared></config>""")
    local, cloud, missing = config.security.url_filtering_profiles

    assert local.local_inline_cat == "local-category"
    assert "local_inline_cat" in local.explicit_fields
    assert cloud.cloud_inline_cat == "cloud-category"
    assert "cloud_inline_cat" in cloud.explicit_fields
    assert missing.local_inline_cat is missing.cloud_inline_cat is None


def test_selected_threat_exception_time_attribute_and_exempt_ip_are_extracted():
    config = build_panos_config("""<config><shared><profiles><vulnerability><entry name='vulnerability-main'>
      <threat-exception><entry name='allow-known'><action><alert/></action>
        <time-attribute><interval>60</interval><threshold>10</threshold><track-by>source-and-destination</track-by><future-time>keep-time</future-time></time-attribute>
        <exempt-ip><member>192.0.2.10</member></exempt-ip><future-exception>keep-exception</future-exception>
      </entry></threat-exception>
    </entry></vulnerability></profiles></shared></config>""")
    profile, = config.security.vulnerability_profiles
    exception, = profile.exceptions
    assert (exception.action, exception.time_interval, exception.time_threshold, exception.time_track_by) == ("alert", "60", "10", "source-and-destination")
    assert exception.exempt_ips == ["192.0.2.10"]
    assert {"time_interval", "time_threshold", "time_track_by", "exempt_ips"} <= exception.explicit_fields
    assert "time_attribute" not in exception.explicit_fields
    assert exception.raw_extra["time-attribute"]["future-time"] == "keep-time"
    assert exception.raw_extra["future-exception"] == "keep-exception"


def test_inline_cloud_and_signature_exceptions_report_and_account_by_scope():
    source = """<config><devices><entry name="fw"><vsys>
    <entry name="one"><profiles><spyware><entry name="p">
      <mica-engine-spyware-enabled><entry name="m"><inline-policy-action>reset-both</inline-policy-action><local-deep-learning>yes</local-deep-learning></entry>
        <entry name="m"><inline-policy-action>allow</inline-policy-action><future>keep</future></entry></mica-engine-spyware-enabled>
      <threat-exception><entry name="123"><action><block-ip><track-by>source</track-by><duration>60</duration></block-ip></action>
        <packet-capture>single-packet</packet-capture><exempt-ip><member>192.0.2.5</member><entry name="192.0.2.1"/><entry name="192.0.2.2"><future>keep</future></entry></exempt-ip></entry></threat-exception>
    </entry></spyware></profiles></entry>
    <entry name="two"><profiles><spyware><entry name="p">
      <mica-engine-spyware-enabled><entry name="m"><inline-policy-action>allow</inline-policy-action></entry></mica-engine-spyware-enabled>
      <threat-exception><entry name="123"><action><default/></action><exempt-ip><entry name="192.0.2.1"/></exempt-ip></entry></threat-exception>
    </entry></spyware></profiles></entry></vsys></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    first, second = analysis.config.security.anti_spyware_profiles
    assert first.inline_cloud_models[0].inline_policy_action == "reset-both"
    assert first.inline_cloud_models[0].local_deep_learning == "yes"
    assert first.inline_cloud_models[1].raw_extra["future"] == "keep"
    assert "mica-engine-spyware-enabled" not in first.raw_extra
    assert first.threat_exceptions
    exc = first.signature_exceptions[0]
    assert exc.action == "block-ip" and exc.action_settings["duration"] == "60"
    assert exc.packet_capture == "single-packet" and exc.exempt_ip_members == ["192.0.2.5"]
    assert [ip.name for ip in exc.exempt_ips] == ["192.0.2.1", "192.0.2.2"]
    assert second.signature_exceptions[0].action == "default"
    records = [r for r in analysis.config.source_inventory if "/profiles/spyware/entry/" in r.source_path and any(s in r.source_path for s in ("mica-engine", "threat-exception"))]
    assert [analysis.accounting.inventory_status(r) for r in records] == ["EXTRACTED", "PARTIAL", "PARTIAL", "EXTRACTED", "PARTIAL", "EXTRACTED", "EXTRACTED", "EXTRACTED"]
    preview = reporter.build_preview(analysis)
    profile = preview["sections"]["anti_spyware_profiles"][0]
    assert profile["inline_cloud_models"][0]["local_deep_learning"] == "yes"
    assert profile["signature_exceptions"][0]["exempt_ips"][0]["name"] == "192.0.2.1"
    coverage = {r["domain"]: r for r in preview["extraction_coverage"]}
    assert coverage["inline_cloud_models"]["typed_objects"] == 3
    assert coverage["spyware_exception_exempt_ip"]["typed_objects"] == 3
    out = io.BytesIO()
    reporter.export_excel(analysis, out, profile="full")
    workbook = load_workbook(io.BytesIO(out.getvalue()), read_only=True, data_only=True)
    rows = list(workbook["Anti-Spyware Profiles"].values)
    header = next(row for row in rows if "Inline Cloud Models" in row)
    row = next(row for row in rows if "reset-both" in str(row))
    assert "reset-both" in row[header.index("Inline Cloud Models")]
    assert "192.0.2.1" in row[header.index("Signature Exceptions")]
    rows = list(workbook["Extraction Coverage"].values)
    header = next(row for row in rows if "Source Domain" in row)
    row = next(row for row in rows if "spyware_exception_exempt_ip" in row)
    assert row[header.index("Source Records")] == row[header.index("Typed Objects")] == 3
    second.signature_exceptions.clear()
    assert build_source_accounting(analysis.config, analysis.derived).inventory_status(records[-1]) == "SOURCE_ONLY"


def test_dns_categories_extract_and_report_with_scoped_accounting():
    source = """<config><devices><entry name="fw"><vsys>
      <entry name="vsys1"><profiles><spyware><entry name="profile"><botnet-domains>
        <dns-security-categories>
          <entry name="same"><action>sinkhole</action><log-level>high</log-level><packet-capture>single-packet</packet-capture></entry>
          <entry name="same"><action>allow</action><future-field>keep</future-field></entry>
        </dns-security-categories>
        <advanced-dns-security-categories><entry name="advanced"><action>block</action><log-level>medium</log-level></entry></advanced-dns-security-categories>
      </botnet-domains></entry></spyware></profiles></entry>
      <entry name="vsys2"><profiles><spyware><entry name="profile"><botnet-domains>
        <dns-security-categories><entry name="same"><action>block</action></entry></dns-security-categories>
      </botnet-domains></entry></spyware></profiles></entry>
    </vsys></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    first, second = analysis.config.security.anti_spyware_profiles
    assert first.botnet_domains and first.dns_security_categories[0].packet_capture == "single-packet"
    assert first.dns_security_categories[1].raw_extra["future-field"] == "keep"
    assert first.advanced_dns_security_categories[0].packet_capture is None
    assert second.dns_security_categories[0].action == "block"
    records = [r for r in analysis.config.source_inventory if r.source_path.endswith(("/dns-security-categories/entry", "/advanced-dns-security-categories/entry"))]
    assert [analysis.accounting.inventory_status(r) for r in records] == ["EXTRACTED", "PARTIAL", "EXTRACTED", "EXTRACTED"]
    preview = reporter.build_preview(analysis)
    profiles = preview["sections"]["anti_spyware_profiles"]
    assert profiles[0]["dns_security_categories"][0]["log_level"] == "high"
    assert profiles[0]["advanced_dns_security_categories"][0]["action"] == "block"
    coverage = {row["domain"]: row for row in preview["extraction_coverage"]}
    assert (coverage["dns_security_categories"]["source_records"], coverage["dns_security_categories"]["typed_objects"]) == (3, 3)
    assert coverage["advanced_dns_security_categories"]["status"] == "EXTRACTED"
    output = io.BytesIO()
    reporter.export_excel(analysis, output, profile="full")
    workbook = load_workbook(io.BytesIO(output.getvalue()), read_only=True, data_only=True)
    rows = list(workbook["Anti-Spyware Profiles"].values)
    headers = next(row for row in rows if "DNS Security Categories" in row)
    row = next(row for row in rows if "single-packet" in str(row))
    assert "sinkhole" in row[headers.index("DNS Security Categories")]
    assert "advanced" in row[headers.index("Advanced DNS Security Categories")]
    rows = list(workbook["Extraction Coverage"].values)
    headers = next(row for row in rows if "Source Domain" in row)
    row = next(row for row in rows if "dns_security_categories" in row)
    assert row[headers.index("Source Records")] == 3
    assert row[headers.index("Typed Objects")] == 3
    first.advanced_dns_security_categories.clear()
    accounting = build_source_accounting(analysis.config, analysis.derived)
    assert accounting.inventory_status(records[2]) == "SOURCE_ONLY"


def test_dns_lists_exceptions_and_sinkhole_are_scoped_and_reported():
    source = """<config><devices><entry name="fw"><vsys>
      <entry name="vsys1"><profiles><spyware><entry name="profile"><botnet-domains>
        <lists><entry name="list"><action><sinkhole/></action><packet-capture>single-packet</packet-capture></entry>
          <entry name="list"><action><future><setting>keep</setting></future></action></entry></lists>
        <whitelist><entry name="example.test"/><entry name="unknown.test"><future>keep</future></entry></whitelist>
        <threat-exception><entry name="123"/></threat-exception>
        <sinkhole><ipv4-address>192.0.2.1</ipv4-address><ipv6-address>2001:db8::1</ipv6-address><future>keep</future></sinkhole>
      </botnet-domains></entry></spyware></profiles></entry>
      <entry name="vsys2"><profiles><spyware><entry name="profile"><botnet-domains>
        <lists><entry name="list"><action><block/></action></entry></lists>
        <whitelist><entry name="example.test"/></whitelist>
        <sinkhole><ipv4-address>192.0.2.2</ipv4-address></sinkhole>
      </botnet-domains></entry></spyware></profiles></entry>
    </vsys></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    first, second = analysis.config.security.anti_spyware_profiles
    assert first.dns_signature_lists[0].action == "sinkhole"
    assert first.dns_signature_lists[1].action is None
    assert "action" in first.dns_signature_lists[1].raw_extra
    assert second.dns_signature_lists[0].action == "block"
    assert first.dns_allow_list[0].name == "example.test"
    assert first.dns_threat_exceptions[0].name == "123"
    assert first.dns_sinkhole.ipv6_address == "2001:db8::1"
    assert first.dns_sinkhole.raw_extra["future"] == "keep"
    records = [r for r in analysis.config.source_inventory if "/botnet-domains/" in r.source_path and r.source_path.endswith("/entry")]
    assert [analysis.accounting.inventory_status(r) for r in records] == ["EXTRACTED", "PARTIAL", "EXTRACTED", "PARTIAL", "EXTRACTED", "EXTRACTED", "EXTRACTED"]
    preview = reporter.build_preview(analysis)
    profile = preview["sections"]["anti_spyware_profiles"][0]
    assert profile["dns_signature_lists"][0]["packet_capture"] == "single-packet"
    assert profile["dns_allow_list"][0]["name"] == "example.test"
    assert profile["dns_threat_exceptions"][0]["name"] == "123"
    assert profile["dns_sinkhole"]["ipv4_address"] == "192.0.2.1"
    coverage = {row["domain"]: row for row in preview["extraction_coverage"]}
    assert coverage["dns_signature_lists"]["source_records"] == coverage["dns_signature_lists"]["typed_objects"] == 3
    output = io.BytesIO()
    reporter.export_excel(analysis, output, profile="full")
    wb = load_workbook(io.BytesIO(output.getvalue()), read_only=True, data_only=True)
    rows = list(wb["Anti-Spyware Profiles"].values)
    header = next(row for row in rows if "DNS Signature Lists" in row)
    row = next(row for row in rows if "single-packet" in str(row))
    for column, value in (("DNS Signature Lists", "sinkhole"), ("DNS Allow List", "example.test"),
                          ("DNS Threat Exceptions", "123"), ("DNS Sinkhole", "192.0.2.1")):
        assert value in row[header.index(column)]
    rows = list(wb["Extraction Coverage"].values)
    header = next(row for row in rows if "Source Domain" in row)
    row = next(row for row in rows if "dns_signature_lists" in row)
    assert row[header.index("Source Records")] == row[header.index("Typed Objects")] == 3
    first.dns_threat_exceptions.clear()
    assert build_source_accounting(analysis.config, analysis.derived).inventory_status(records[4]) == "SOURCE_ONLY"
