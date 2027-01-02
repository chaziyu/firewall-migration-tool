from io import BytesIO

from openpyxl import load_workbook

from tests.support.analysis import read_fixture

from fwmigrate.vendors.palo_alto.model.objects.schedule import PANSchedule
from fwmigrate.vendors.palo_alto.model.objects.service import PANService, PANServiceGroup
from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.web_report import build_panos_preview


def test_service_and_group_variants_are_extracted_from_source():
    config = build_panos_config(read_fixture("palo_alto/services.xml"))
    services = {item.name: item for item in config.objects.services}
    groups = {item.name: item for item in config.objects.service_groups}

    assert services["TCP-Source"].tcp.port == "8443"
    assert services["TCP-Source"].tcp.source_port == "1024-65535"
    assert services["Both-Protocols"].tcp.port == "80"
    assert services["Both-Protocols"].udp.port == "80"
    assert services["Missing-Port"].tcp.port is None
    assert groups["Basic-Services"].members == ["TCP-443", "UDP-53"]


def test_service_contract_preserves_explicit_state_scope_inventory_and_redaction(assert_source_contract):
    secret = "service-secret-value"
    config = build_panos_config(
        f"""<config><shared>
          <service>
            <entry name='explicit'><protocol><tcp><port>443</port><future-protocol>keep-nested</future-protocol><future-password>{secret}</future-password></tcp></protocol><description>no</description><future-setting>keep</future-setting></entry>
            <entry name='missing'><protocol><tcp/></protocol></entry>
          </service>
          <service-group><entry name='group'><members><member>explicit</member></members><future-toggle>no</future-toggle></entry></service-group>
        </shared></config>"""
    )
    explicit, missing = config.objects.services
    group = config.objects.service_groups[0]

    assert isinstance(explicit, PANService)
    assert isinstance(group, PANServiceGroup)
    assert explicit.tcp.port == "443"
    assert explicit.description == "no"
    assert missing.tcp.port is None
    assert explicit.raw_extra["future-setting"] == "keep"
    assert explicit.tcp.raw_extra["future-protocol"] == "keep-nested"
    assert "future-protocol" not in explicit.raw_extra
    assert group.raw_extra["future-toggle"] == "no"
    assert explicit.scope.kind == group.scope.kind == "shared"
    assert_source_contract(explicit, config)
    assert_source_contract(group, config)
    assert secret not in str(config.model_dump())


def test_service_group_disable_override_is_typed_source_state():
    config = build_panos_config("""<config><devices><entry name='panorama'><device-group><entry name='dg'>
      <service-group><entry name='managed'><members><member>svc</member></members><disable-override>yes</disable-override></entry></service-group>
    </entry></device-group></entry></devices></config>""")
    group = config.objects.service_groups[0]
    assert group.disable_override == "yes"
    assert "disable_override" in group.explicit_fields
    assert "disable-override" not in group.raw_extra


def test_service_override_preserves_explicit_yes_no_presence():
    source = """<config><shared><service>
      <entry name='missing'><protocol><tcp><port>443</port></tcp></protocol></entry>
      <entry name='disabled'><protocol><tcp><override><no/></override></tcp></protocol></entry>
      <entry name='enabled'><protocol><tcp><override><yes/></override></tcp></protocol></entry>
      <entry name='timeout'><protocol><tcp><override><yes><timeout>300</timeout></yes></override></tcp></protocol></entry>
    </service></shared></config>"""
    config = build_panos_config(source)
    values = {item.name: item.tcp.override for item in config.objects.services}
    assert values["missing"] is None
    assert values["disabled"].enabled == "no" and values["disabled"].explicit_fields == {"enabled"}
    assert values["enabled"].enabled == "yes" and "enabled" in values["enabled"].explicit_fields
    assert (values["timeout"].enabled, values["timeout"].timeout) == ("yes", "300")
    assert {"enabled", "timeout"} <= values["timeout"].explicit_fields


def test_custom_applications_extract_only_from_supported_contexts():
    config = build_panos_config("""<config><shared>
      <application><entry name='custom-a'><category>business-systems</category><subcategory>web-based</subcategory>
        <technology>browser-based</technology><risk>3</risk><description>Example app</description>
        <signature><and-condition><or-condition><member>synthetic-member</member></or-condition></and-condition></signature>
      </entry></application>
      <alg-override><application><entry name='not-an-app'><category>invalid</category></entry></application></alg-override>
    </shared><devices><entry name='panorama'><device-group><entry name='dg-a'>
      <application><entry name='panorama-app'><category>business-systems</category></entry></application>
    </entry></device-group></entry></devices></config>""")

    assert [item.name for item in config.objects.custom_applications] == ["custom-a", "panorama-app"]
    item = config.objects.custom_applications[0]
    assert (item.category, item.subcategory, item.technology, item.risk, item.description) == (
        "business-systems", "web-based", "browser-based", "3", "Example app")
    assert item.signature["and-condition"]["or-condition"] == {"member": "synthetic-member"}
    assert "signature" not in item.raw_extra


def test_custom_application_references_resolve_by_scope_and_keep_predefined_fallback():
    analysis = PaloAltoSourceReporter().analyze_source("""<config><devices><entry name='fw'>
      <vsys><entry name='vsys1'><application>
        <entry name='scoped-app'><category>business</category></entry>
      </application><application-group><entry name='bundle'><members><member>scoped-app</member></members></entry></application-group>
      <rulebase><security><rules><entry name='use-app'><application><member>scoped-app</member><member>web-browsing</member></application></entry></rules></security></rulebase>
      </entry><entry name='vsys2'><application><entry name='scoped-app'><category>other</category></entry></application></entry></vsys>
    </entry></devices></config>""")
    refs = [item for item in analysis.relationships.reference_resolutions
            if item.owner_family == "policy" and item.owner_field == "application"]

    assert len(analysis.config.objects.custom_applications) == 2
    custom = next(item for item in refs if item.reference_name == "scoped-app")
    predefined = next(item for item in refs if item.reference_name == "web-browsing")
    group_member = next(item for item in analysis.relationships.reference_resolutions
                        if item.owner_family == "application-group" and item.owner_field == "members")
    assert custom.status == "RESOLVED" and custom.expected_family == "application"
    assert custom.target_source_path == "config/devices/entry/vsys/entry/application/entry"
    assert custom.resolved_target_scope.vsys == "vsys1"
    assert predefined.status == "SOURCE_ONLY"
    assert group_member.status == "RESOLVED" and group_member.expected_family == "application"
    preview = build_panos_preview(analysis)
    assert len(preview["sections"]["applications"]) == 2
    coverage = {item["domain"]: item for item in preview["extraction_coverage"]}
    assert coverage["custom_application"]["typed_objects"] == 2


def test_custom_application_and_ipsec_disabled_are_projected_to_full_excel():
    analysis = PaloAltoSourceReporter().analyze_source("""<config><shared>
      <application><entry name='custom-a'><category>business</category><subcategory>web</subcategory>
        <technology>browser</technology><risk>2</risk><description>Example</description></entry></application>
      <network><ipsec><entry name='vpn-a'><disabled>yes</disabled></entry></ipsec></network>
    </shared></config>""")
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    workbook = load_workbook(BytesIO(output.getvalue()), read_only=True, data_only=True)

    applications = list(workbook["Custom Applications"].values)
    app_header = next(row for row in applications if "Name" in row)
    assert "Category" in app_header and "Description" in app_header
    assert any(row[app_header.index("Name")] == "custom-a" for row in applications)
    tunnels = list(workbook["IPsec Tunnels"].values)
    tunnel_header = next(row for row in tunnels if "Disabled" in row)
    tunnel_row = next(row for row in tunnels if "vpn-a" in row)
    assert tunnel_row[tunnel_header.index("Disabled")] == "yes"


def test_recurring_and_non_recurring_schedules_are_extracted_from_source():
    config = build_panos_config(read_fixture("palo_alto/schedules.xml"))
    schedules = {(item.scope.name, item.name): item for item in config.objects.schedules}

    assert schedules[("vsys1", "Daily-Multiple")].recurring.daily == ["08:00-12:00", "13:00-17:00"]
    assert schedules[("vsys1", "Weekly-Different")].recurring.weekly == {
        "monday": ["08:00-12:00"],
        "tuesday": ["14:00-18:00"],
    }
    once = schedules[("vsys1", "Once-One")]
    assert once.non_recurring == ["2026/09/01@08:00-2026/09/01@17:00"]
    assert "non_recurring" in once.explicit_fields
    assert "recurring" not in once.explicit_fields
    assert schedules[("vsys1", "Unknown-Schedule")].raw_extra["future-setting"] == "retain-me"


def test_schedule_contract_preserves_explicit_state_scope_inventory_and_redaction(assert_source_contract):
    secret = "schedule-secret-value"
    config = build_panos_config(
        f"""<config><shared><schedule>
          <entry name='explicit'><schedule-type><recurring><daily><member>08:00-17:00</member></daily><future-nested>keep-nested</future-nested><future-password>{secret}</future-password></recurring></schedule-type><future-toggle>no</future-toggle></entry>
          <entry name='missing'/>
        </schedule></shared></config>"""
    )
    explicit, missing = config.objects.schedules

    assert isinstance(explicit, PANSchedule)
    assert explicit.recurring.daily == ["08:00-17:00"]
    assert missing.recurring is None
    assert missing.non_recurring is None
    assert explicit.raw_extra["future-toggle"] == "no"
    assert explicit.recurring.raw_extra["future-nested"] == "keep-nested"
    assert "future-nested" not in explicit.raw_extra
    assert explicit.scope.kind == "shared"
    assert_source_contract(explicit, config)
    assert secret not in str(config.model_dump())


def test_unknown_weekly_schedule_children_stay_untyped_source_evidence():
    config = build_panos_config(
        """<config><shared><schedule><entry name='weekly-future'><schedule-type><recurring><weekly>
          <monday><member>08:00-17:00</member><future-setting>keep-day</future-setting></monday>
          <funday><member>09:00-10:00</member></funday>
        </weekly></recurring></schedule-type></entry></schedule></shared></config>"""
    )

    recurring = config.objects.schedules[0].recurring
    assert recurring.weekly == {"monday": ["08:00-17:00"]}
    assert recurring.raw_extra["weekly"]["funday"] == {"member": "09:00-10:00"}
    assert recurring.raw_extra["weekly"]["monday"]["future-setting"] == "keep-day"
