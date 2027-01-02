import io
from pathlib import Path

from openpyxl import load_workbook

from fwmigrate.source_reporting.metrics import SourceReportMetrics
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter


FIXTURE = Path(__file__).parents[2] / "fixtures" / "example_palo_alto.xml"


def test_palo_alto_source_preview_and_excel_are_registered():
    client = make_client()
    source = FIXTURE.read_bytes()

    preview = client.post(
        "/api/preview",
        data={
            "source_vendor": "palo_alto",
        },
        files={"file": ("panos.xml", source, "application/xml")},
    )

    assert preview.status_code == 200
    payload = preview.get_json()
    assert payload["vendor"] == "palo_alto"
    assert payload["summary"]["policies"] >= 0
    severity = payload["summary"]["validation"]["severity_counts"]
    assert severity["error"] == sum(issue["severity"] == "error" for issue in payload["validation"])
    assert severity["warning"] == sum(issue["severity"] == "warning" for issue in payload["validation"])
    assert payload["summary"]["objects"]["interfaces"] == len(payload["sections"]["interface_topology"])
    assert payload["summary"]["objects"]["policies"] == len(payload["sections"]["policies"])
    assert set(payload["sections"]) >= {"interfaces", "addresses", "address_groups", "services", "service_groups", "policies", "nat", "routes", "validation"}

    workbook = client.post(
        "/api/extract/excel",
        data={
            "source_vendor": "palo_alto",
            "source": __import__("json").dumps(payload["source_evidence"]),
        },
        content_type="multipart/form-data",
    )

    assert workbook.status_code == 200
    exported = load_workbook(io.BytesIO(workbook.data), read_only=True, data_only=True)
    assert "Interfaces" in exported.sheetnames
    assert any(
        len(row) >= 3 and row[1] == "Source File" and row[2] == "panos.xml"
        for row in exported["Summary"].iter_rows(values_only=True)
    )
    assert next(exported["Interfaces"].iter_rows(min_row=2, max_row=2, max_col=1, values_only=True))[0] == "Back to Summary"
    assert {"Source Inventory", "Extraction Coverage", "PAN-OS Source Appendix"}.isdisjoint(exported.sheetnames)


from tests.support.analysis import analyze_source_cached, get_reporter, read_fixture
from tests.support.workbooks import export_and_open_workbook
from tests.support.web import make_client


def test_palo_alto_reporter_keeps_source_result_native_and_scope_aware():
    source = read_fixture("example_palo_alto.xml")
    reporter = get_reporter("palo_alto")
    analysis = analyze_source_cached("palo_alto", source)

    assert analysis.config.source_format == "xml"
    assert analysis.config.source_inventory
    assert analysis.config.scopes
    assert analysis.config.source_inventory[0].source_path
    assert not hasattr(analysis.config, "canonical_ir")
    assert not hasattr(analysis, "legacy_extraction")
    assert reporter.build_preview(analysis)["vendor"] == "palo_alto"
    workbook = export_and_open_workbook("palo_alto", source)
    assert "Summary" in workbook.sheetnames
    workbook.close()


def test_shared_report_registry_covers_each_registered_typed_collection():
    from fwmigrate.vendors.palo_alto.extraction.registry import registered_typed_collections
    from fwmigrate.vendors.palo_alto.reporting.registry import REPORT_SECTIONS

    specs_by_id = {spec.section_id: spec for spec in REPORT_SECTIONS}
    collection_aliases = {
        "ipsec_tunnels": "vpn_tunnels",
        "log_forwarding_profiles": "log_profiles",
    }
    assert {
        collection_aliases.get(collection, collection)
        for collection in registered_typed_collections()
    } <= set(specs_by_id)
    web_keys = [spec.web_key for spec in REPORT_SECTIONS if spec.web_key]
    assert len(web_keys) == len(set(web_keys))


def test_generic_source_projection_preserves_identity_and_unknown_fields():
    from fwmigrate.vendors.palo_alto.reporting.builder import build_report_dataset

    analysis = PaloAltoSourceReporter().analyze_source("""<config><shared>
      <local-user-group><entry name="future-group"><future-value>keep-me</future-value></entry></local-user-group>
    </shared></config>""")
    dataset = build_report_dataset(analysis)
    rows = dataset.section_rows("local_user_groups")
    assert rows[0]["name"] == "future-group"
    assert rows[0]["source_identity"]
    assert rows[0]["additional_settings"]["future-value"] == "keep-me"


def test_palo_alto_preview_exposes_interface_tree_and_vpn_attachment():
    source = """<config><devices><entry name='fw'><network><interface>
      <ethernet><entry name='ethernet1/1'><layer3><aggregate-group>ae1</aggregate-group><units><entry name='ethernet1/1.10'/></units></layer3></entry></ethernet>
      <aggregate-ethernet><entry name='ae1'><layer3/></entry></aggregate-ethernet>
      <tunnel><units><entry name='tunnel.1'/></units></tunnel>
      <ipsec><entry name='vpn1'><tunnel-interface>tunnel.1</tunnel-interface><auto-key><ike-gateway><member>gw1</member></ike-gateway></auto-key></entry></ipsec>
    </interface></network></entry></devices></config>"""
    payload = PaloAltoSourceReporter().build_preview(PaloAltoSourceReporter().analyze_source(source))

    rows = payload["sections"]["interface_topology"]
    assert any(row["display_name"].endswith("ethernet1/1") and row["aggregate"] == "ae1" for row in rows)
    assert any(row["parent"] == "ethernet1/1" and "ethernet1/1.10" in row["display_name"] for row in rows)
    assert payload["sections"]["vpn_tunnels"][0]["interface"] == "tunnel.1"
    assert payload["sections"]["vpn_tunnels"][0]["ike_gateways"] == ["gw1"]


def test_palo_alto_native_source_evidence_redacts_secret_values():
    source = "<config><shared><entry name='admin'><password>do-not-export</password></entry></shared></config>"

    analysis = PaloAltoSourceReporter().analyze_source(source)

    assert "do-not-export" not in str(analysis.config.model_dump())


def test_palo_alto_redacts_typed_inventory_preview_excel_and_validation():
    secret = "typed-secret-value"
    source = f"<config><shared><address><entry name='x'><future-password>{secret}</future-password></entry></address></shared></config>"
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)

    address = analysis.config.objects.addresses[0]
    record = analysis.config.source_inventory[0]
    assert secret not in str(address.raw_extra)
    assert secret not in str(record.values)
    assert secret not in str(record.raw_xml)
    assert secret not in str(analysis.config.model_dump())
    assert secret not in str(analysis.validation)

    preview = reporter.build_preview(analysis)
    assert secret not in str(preview)

    output = io.BytesIO()
    reporter.export_excel(analysis, output)
    workbook = load_workbook(io.BytesIO(output.getvalue()), read_only=True, data_only=True)
    assert secret not in "\n".join(str(cell.value) for sheet in workbook.worksheets for row in sheet.iter_rows() for cell in row)
def test_palo_alto_source_metrics_have_safe_stage_counts():
    metrics = SourceReportMetrics()
    analysis = PaloAltoSourceReporter().analyze_source(
        "<config version='10.2'><devices><entry name='localhost.localdomain'></entry></devices></config>",
        metrics=metrics,
    )

    assert {stage.stage for stage in metrics.stages} >= {
        "source.parse", "source.sanitize", "source.extract_inventory",
        "source.validate", "source.accounting",
    }
    assert metrics.metadata["input_bytes"] > 0
    assert metrics.metadata["source_object_count"] == len(analysis.config.source_inventory)
    assert metrics.metadata["validation_issue_count"] == len(analysis.validation.issues)
    assert "<config" not in repr(metrics.as_dict())


from pathlib import Path

from fwmigrate.source_reporting.web_report import normalize_web_report


def test_reference_findings_keep_exact_owner_identity_in_normalized_preview():
    source = """<config><shared><profile-group><entry name='same'><vulnerability><member>missing-profile</member></vulnerability></entry></profile-group>
      <pre-rulebase><security><rules><entry name='same'><source><member>missing-address</member></source></entry></rules></security></pre-rulebase>
      <post-rulebase><security><rules><entry name='same'><source><member>any</member></source></entry></rules></security></post-rulebase>
    </shared></config>"""
    reporter = PaloAltoSourceReporter()
    preview = normalize_web_report(reporter.build_preview(reporter.analyze_source(source)), "palo_alto")
    sections = preview["sections"]
    assert len(sections["unresolved_references"]) == 2
    assert all(isinstance(item, str) for item in sections["unresolved_references"])
    analysis = reporter.analyze_source(source)
    deferred = reporter.build_preview(analysis, defer_details=True)
    assert deferred["summary"]["unresolved_references"] == len(sections["unresolved_references"])
    assert deferred["unresolved_references"] == []
    assert deferred["sections"]["unresolved_references"] == []
    detail = reporter.build_preview(analysis, detail_section="unresolved_references")
    assert detail["rows"] == sections["unresolved_references"]
    assert detail["unresolved_references"] == preview["unresolved_references"]
    targets = {"policy": sections["policies"], "security-profile-group": sections["security_profile_groups"]}
    for finding in sections["validation"]:
        matches = [row for row in targets[finding["object_type"]]
                   if row["source_identity"] == finding["source_identity"]]
        assert len(matches) == 1
        assert matches[0]["source_path"] == finding["source_path"]
        if finding["object_type"] == "policy":
            assert matches[0]["rulebase_position"] == "pre"


def test_web_report_has_expected_sections():
    source = (Path(__file__).parents[2] / "fixtures" / "example_palo_alto.xml").read_text()
    preview = PaloAltoSourceReporter().build_preview(PaloAltoSourceReporter().analyze_source(source))
    sections = preview["sections"]
    assert {"interfaces", "policies", "nat", "validation"}.issubset(sections)
    assert preview["vendor"] == "palo_alto"
    assert isinstance(preview["summary"]["objects"], dict)
    assert isinstance(preview["summary"]["validation"], dict)
    assert isinstance(preview["summary"]["scopes"], list)
    assert preview["summary"]["scopes"] == preview["summary"]["vdoms"]
    assert isinstance(preview["summary"]["scope_identities"], list)
    assert len(preview["summary"]["scope_identities"]) == preview["summary"]["scope_count"]
    assert preview["summary"]["scope_count"] >= len(preview["summary"]["scopes"])


def test_web_report_counts_and_sections_include_identity_and_sdwan_domains():
    source = """<config><shared>
      <local-user><entry name='alice'><disabled>no</disabled><password>do-not-export</password></entry></local-user>
      <local-user-group><entry name='admins'><members><member>alice</member></members></entry></local-user-group>
      <group-mapping><entry name='ldap'><server-profile>ldap-main</server-profile></entry></group-mapping>
      <admin-role><entry name='operator'/></admin-role>
      <network><sdwan><interface-profile><entry name='wan'/></interface-profile><rules><entry name='prefer'/></rules></sdwan></network>
    </shared></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    preview = reporter.build_preview(analysis)

    objects = preview["summary"]["objects"]
    assert objects["local_users"] == 1
    assert objects["local_user_groups"] == 1
    assert objects["group_mappings"] == 1
    assert objects["admin_roles"] == 1
    assert objects["sdwan_interface_profiles"] == 1
    assert preview["summary"]["local_users"] == 1
    assert {"local_users", "local_user_groups", "group_mappings"} <= set(preview["sections"])
    assert preview["sections"]["local_users"][0]["password_configured"] is True
    assert "do-not-export" not in str(preview)


def test_same_named_scoped_policies_keep_review_reasons_in_their_scope():
    source = """<config><devices><entry name='panorama'><device-group>
      <entry name='dg-a'><pre-rulebase><security><rules><entry name='Allow-Web'><from><member>any</member></from><to><member>any</member></to><source><member>missing-a</member></source><destination><member>any</member></destination><action>allow</action></entry></rules></security></pre-rulebase></entry>
      <entry name='dg-b'><pre-rulebase><security><rules><entry name='Allow-Web'><from><member>any</member></from><to><member>any</member></to><source><member>any</member></source><destination><member>any</member></destination><action>allow</action></entry></rules></security></pre-rulebase></entry>
    </device-group></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    preview = reporter.build_preview(reporter.analyze_source(source))
    rows = preview["sections"]["policies"]
    assert len(rows) == 2
    assert rows[0]["name"] == rows[1]["name"] == "Allow-Web"
    assert rows[0]["review"]
    assert rows[1]["review"] == []
    assert rows[0]["scope_type"] == rows[1]["scope_type"] == "device-group"
    assert rows[0]["scope_name"] == "dg-a"
    assert rows[0]["rulebase_position"] == "pre"
    assert "vdom" not in rows[0] and "nat" not in rows[0]


def test_preview_reports_shared_scope_and_keeps_security_and_nat_separate():
    source = """<config><shared>
      <rulebase><security><rules><entry name='allow-web'><action>allow</action></entry></rules></security>
        <nat><rules><entry name='snat'><source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface></interface-address></dynamic-ip-and-port></source-translation></entry></rules></nat>
      </rulebase>
    </shared></config>"""
    preview = PaloAltoSourceReporter().build_preview(PaloAltoSourceReporter().analyze_source(source))
    policy = preview["sections"]["policies"][0]
    nat = preview["sections"]["nat"][0]
    assert (policy["scope_type"], policy["scope_name"], policy["rulebase_position"]) == ("shared", "shared", "local")
    assert (nat["scope_type"], nat["scope_name"], nat["rulebase_position"]) == ("shared", "shared", "local")
    assert "nat" not in policy


def test_preview_includes_logical_router_routes_with_ownership():
    source = """<config><shared><network>
      <virtual-router><entry name='vr'><routing-table><ip><static-route><entry name='vr-route'><destination>0.0.0.0/0</destination></entry></static-route></ip></routing-table></entry></virtual-router>
      <logical-router><entry name='lr'><vrf><entry name='production'><routing-table><ip><static-route><entry name='lr-route'><destination>10.0.0.0/8</destination></entry></static-route></ip></routing-table></entry></vrf></entry></logical-router>
    </network></shared></config>"""
    reporter = PaloAltoSourceReporter()
    preview = reporter.build_preview(reporter.analyze_source(source))
    routes = preview["sections"]["routes"]
    assert {(row["route_id"], row["router_type"], row["router"], row["vrf"]) for row in routes} == {
        ("vr-route", "virtual-router", "vr", None), ("lr-route", "logical-router", "lr", "production")
    }
    assert preview["summary"]["objects"]["routes"] == preview["summary"]["routes"] == 2


def test_preview_serializes_interface_topology_rows():
    source = """<config><devices><entry name='fw'><network><interface>
      <ethernet><entry name='ethernet1/1'><layer3><aggregate-group>ae1</aggregate-group></layer3></entry></ethernet>
      <aggregate-ethernet><entry name='ae1'><layer3/></entry></aggregate-ethernet>
    </interface></network></entry></devices></config>"""
    preview = PaloAltoSourceReporter().build_preview(PaloAltoSourceReporter().analyze_source(source))
    rows = preview["sections"]["interface_topology"]
    member = next(row for row in rows if row["name"] == "ethernet1/1")
    aggregate = next(row for row in rows if row["name"] == "ae1")
    assert member["aggregate"] == "ae1"
    assert member["topology_parent_id"] == aggregate["topology_id"]
    assert member["topology_depth"] == 1
    assert aggregate["topology_child_count"] == 1
    assert any(edge["relation_type"] == "aggregate-membership" and edge["target_id"] == aggregate["topology_id"]
               for edge in member["topology_relationships"])
    assert preview["summary"]["objects"]["interfaces"] == 2
    assert preview["summary"]["objects"]["topology_nodes"] == 2


def test_preview_preserves_interface_address_snat_semantics():
    source = """<config><shared><rulebase><nat><rules><entry name='snat'>
      <from><member>trust</member></from><to><member>untrust</member></to>
      <source><member>any</member></source><destination><member>any</member></destination>
      <source-translation><dynamic-ip-and-port><interface-address><interface>ethernet1/1</interface><ip>192.0.2.10/32</ip></interface-address></dynamic-ip-and-port></source-translation>
    </entry></rules></nat></rulebase></shared></config>"""
    preview = PaloAltoSourceReporter().build_preview(PaloAltoSourceReporter().analyze_source(source))
    row = preview["sections"]["nat"][0]
    assert row["translation_type"] == "dynamic-ip-and-port"
    assert row["translated_addresses"] == []
    assert row["source_translation_interface"] == "ethernet1/1"
    assert row["source_translation_ip"] == "192.0.2.10/32"


def test_preview_reports_source_inventory_truncation_explicitly():
    entries = "".join(
        f"<entry name='a-{index}'><ip-netmask>192.0.2.{index % 254 + 1}/32</ip-netmask></entry>"
        for index in range(205)
    )
    source = f"<config><shared><address>{entries}</address></shared></config>"
    reporter = PaloAltoSourceReporter()
    preview = reporter.build_preview(reporter.analyze_source(source))

    assert preview["summary"]["records"] == 205
    assert preview["records_total"] == 205
    assert preview["records_returned"] == 200
    assert preview["records_truncated"] is True
    assert len(preview["records"]) == 200
    assert len(preview["sections"]["source_inventory"]) == 205
    assert preview["sections"]["source_inventory"][-1]["name"] == "a-204"

    analysis = reporter.analyze_source(source)
    deferred = reporter.build_preview(analysis, defer_details=True)
    assert deferred["records_total"] == 205
    assert deferred["records_returned"] == 0
    assert deferred["records_truncated"] is True
    assert deferred["records"] == []
    assert deferred["sections"]["source_inventory"] == []
    assert reporter.build_preview(analysis, detail_section="source_inventory")["rows"] == preview["sections"]["source_inventory"]



def test_vulnerability_preview_preserves_count_fields_and_adds_serializable_details():
    import json

    source = """<config><shared><profiles><vulnerability><entry name="ips"><rules>
      <entry name="rule1"><severity><member>critical</member></severity></entry>
      </rules></entry></vulnerability></profiles></shared></config>"""
    reporter = PaloAltoSourceReporter()
    preview = reporter.build_preview(reporter.analyze_source(source))
    row = preview["sections"]["vulnerability_profiles"][0]
    assert row["rules"] == 1 and row["exceptions"] == 0
    assert row["rule_details"][0]["name"] == "rule1"
    assert row["exception_details"] == []
    json.dumps(preview)


def test_extended_panos_sections_and_omitted_models_reach_preview_safely():
    source = """<config version="11.1.0">
      <shared>
        <application-group><entry name="web-apps"><members><member>ssl</member><member>web-browsing</member></members></entry></application-group>
        <dynamic-user-group><entry name="risky-users"><filter>'high-risk'</filter></entry></dynamic-user-group>
        <external-list><entry name="bad-ips"><type><ip><url>https://edl.example.test/list.txt</url><auth><username>edl-user</username><password>PAN_SECRET_EDL</password></auth></ip></type></entry></external-list>
        <custom-url-category><entry name="blocked-urls"><type>URL List</type><list><member>bad.example.test</member></list></entry></custom-url-category>
        <profiles>
          <virus><entry name="strict-av"><packet-capture>yes</packet-capture></entry></virus>
          <spyware><entry name="strict-as"><cloud-inline-analysis>yes</cloud-inline-analysis></entry></spyware>
          <url-filtering><entry name="corp-url"><block><member>malware</member></block></entry></url-filtering>
          <file-blocking><entry name="corp-fb"><description>block exe</description></entry></file-blocking>
          <wildfire-analysis><entry name="corp-wf"><description>wf</description></entry></wildfire-analysis>
          <data-filtering><entry name="corp-df"><data-capture>yes</data-capture></entry></data-filtering>
          <dos-protection><entry name="corp-dos"><type>classified</type></entry></dos-protection>
          <decryption><entry name="corp-decrypt"><ssl-forward-proxy><block-expired-certificate>yes</block-expired-certificate></ssl-forward-proxy></entry></decryption>
        </profiles>
        <server-profile>
          <radius><entry name="rad-1"><timeout>5</timeout><server><entry name="r1"><ip-address>10.0.0.20</ip-address><secret>PAN_SECRET_RADIUS</secret></entry></server></entry></radius>
          <ldap><entry name="ldap-1"><ldap-type>active-directory</ldap-type><bind-password>PAN_SECRET_LDAP</bind-password></entry></ldap>
        </server-profile>
        <certificate><entry name="web-cert"><common-name>fw.example.test</common-name><private-key>PAN_SECRET_PRIVKEY</private-key></entry></certificate>
        <authentication-profile><entry name="auth-ldap"><user-domain>CORP</user-domain></entry></authentication-profile>
      </shared>
      <devices><entry name="fw1">
        <deviceconfig>
          <system><hostname>fw1</hostname><ip-address>10.0.0.1</ip-address><timezone>UTC</timezone></system>
          <high-availability><enabled>yes</enabled><group><group-id>5</group-id></group></high-availability>
        </deviceconfig>
        <network>
          <profiles><interface-management-profile><entry name="mgmt-https"><https>yes</https><ping>yes</ping></entry></interface-management-profile></profiles>
          <vlan><entry name="vlan-100"><virtual-interface><interface>vlan.100</interface></virtual-interface></entry></vlan>
          <virtual-wire><entry name="vw-1"><interface1>ethernet1/1</interface1><interface2>ethernet1/2</interface2></entry></virtual-wire>
          <virtual-router><entry name="vr-default"><ecmp><enable>yes</enable></ecmp></entry></virtual-router>
        </network>
        <vsys><entry name="vsys1">
          <import><network><interface><member>ethernet1/1</member></interface></network></import>
          <rulebase>
            <pbf><rules><entry name="pbf-1"><from><zone><member>trust</member></zone></from><action><forward><egress-interface>ethernet1/2</egress-interface></forward></action></entry></rules></pbf>
            <decryption><rules><entry name="dec-1"><action>decrypt</action><profile>corp-decrypt</profile></entry></rules></decryption>
            <qos><rules><entry name="qos-1"><class>4</class></entry></rules></qos>
          </rulebase>
        </entry></vsys>
      </entry></devices>
    </config>"""
    reporter = PaloAltoSourceReporter()
    preview = reporter.build_preview(reporter.analyze_source(source))
    sections = preview["sections"]
    assert sections["management_profiles"][0]["name"] == "mgmt-https"
    assert sections["interface_imports"][0]["interfaces"] == ["ethernet1/1"]
    assert sections["virtual_routers"][0]["ecmp"]["enable"] == "yes"
    assert sections["system_settings"][0]["timezone"] == "UTC"
    assert sections["ha_configs"][0]["enabled"] == "yes"
    assert sections["pbf_rules"][0]["egress_interface"] == "ethernet1/2"
    assert sections["decryption_rules"][0]["profile"] == "corp-decrypt"
    assert sections["qos_rules"][0]["qos_class"] == "4"
    assert sections["application_groups"][0]["members"] == ["ssl", "web-browsing"]
    assert sections["external_lists"][0]["password_configured"] is True
    assert sections["radius_server_profiles"][0]["secret_configured"] is True
    assert sections["ldap_server_profiles"][0]["bind_password_configured"] is True
    assert sections["certificates"][0]["private_key_configured"] is True
    assert sections["vlans"][0]["virtual_interface"] == "vlan.100"
    assert sections["virtual_wires"][0]["interface1"] == "ethernet1/1"
    import json
    assert "PAN_SECRET_" not in json.dumps(preview)


def test_panos_dhcp_relay_device_objects_scp_ssh_references_and_excel():
    import io
    import json
    from openpyxl import load_workbook
    from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel

    source = """<config>
      <shared>
        <devices><entry name="managed-dev"><source>mac</source><description>Printer</description></entry></devices>
        <profiles>
          <decryption><entry name="dec-prof"/></decryption>
        </profiles>
        <certificate><entry name="srv-cert"><common-name>fw.test</common-name></entry></certificate>
        <ssl-tls-service-profile><entry name="tls-ok"><certificate>srv-cert</certificate></entry><entry name="tls-miss"><certificate>no-such-cert</certificate></entry></ssl-tls-service-profile>
        <server-profile>
          <scp><entry name="scp-1"><hostname>10.0.0.50</hostname><username>scpuser</username><password>PAN_SECRET_SCP</password></entry></scp>
          <ssh><entry name="ssh-1"><hostname>10.0.0.51</hostname><username>sshuser</username><password>PAN_SECRET_SSH</password></entry></ssh>
        </server-profile>
        <log-settings><system><match-list><entry name="sys-all"/></match-list></system></log-settings>
      </shared>
      <devices><entry name="fw1">
        <deviceconfig><setting><alarm><enable>yes</enable></alarm></setting></deviceconfig>
        <network><dhcp><interface><entry name="ethernet1/1"><relay><ip><member>10.0.0.254</member></ip></relay></entry></interface></dhcp></network>
        <vsys><entry name="vsys1">
          <user-identification><enable>yes</enable></user-identification>
          <rulebase><decryption><rules><entry name="dec-rule"><action>decrypt</action><profile>missing-dec</profile></entry></rules></decryption></rulebase>
        </entry></vsys>
      </entry></devices>
    </config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    preview = reporter.build_preview(analysis)
    sections = preview["sections"]

    assert sections["device_objects"][0]["name"] == "managed-dev"
    assert sections["scp_server_profiles"][0]["password_configured"] is True
    assert sections["ssh_server_profiles"][0]["password_configured"] is True
    assert sections["user_id_settings"][0]["setting_type"] == "user-identification"
    assert sections["log_setting_categories"][0]["category"] == "system"
    assert sections["device_setup_settings"][0]["alarm"]["enable"] == "yes"
    assert sections["dhcp_servers"][0]["relay"]["ip"]["member"] == "10.0.0.254"
    assert "PAN_SECRET_" not in json.dumps(preview)

    unresolved = {(r["owner_family"], r["reference_name"], r["status"]) for r in preview["unresolved_references"]}
    assert ("decryption-rule", "missing-dec", "UNRESOLVED") in unresolved
    assert ("ssl-tls-service-profile", "no-such-cert", "UNRESOLVED") in unresolved

    buf = io.BytesIO()
    export_panos_excel(analysis, buf, source_name="test.xml")
    buf.seek(0)
    wb = load_workbook(buf, read_only=True)
    for sheet_name in ("Device Objects", "SCP Server Profiles", "SSH Server Profiles", "Decryption Policies", "Log Setting Categories"):
        assert sheet_name in wb.sheetnames
    wb.close()


def test_preview_resolves_interface_management_access_in_own_scope():
    source = """<config><devices>
      <entry name="fw-a"><network>
        <profiles><interface-management-profile>
          <entry name="mgmt"><https>yes</https><http>no</http><ping>yes</ping>
            <ssh>yes</ssh><permitted-ip><entry name="192.0.2.0/24"/></permitted-ip>
          </entry>
          <entry name="disabled"><http>no</http><https>no</https></entry>
        </interface-management-profile></profiles>
        <interface><ethernet>
          <entry name="ethernet1/1"><layer3><interface-management-profile>mgmt</interface-management-profile>
            <units><entry name="ethernet1/1.10"><tag>10</tag></entry></units></layer3></entry>
          <entry name="ethernet1/2"><layer3><interface-management-profile>missing</interface-management-profile></layer3></entry>
          <entry name="ethernet1/3"><layer3><interface-management-profile>disabled</interface-management-profile></layer3></entry>
        </ethernet></interface>
      </network></entry>
      <entry name="fw-b"><network>
        <profiles><interface-management-profile><entry name="mgmt"><http>yes</http></entry></interface-management-profile></profiles>
        <interface><ethernet><entry name="ethernet1/1"><layer3><interface-management-profile>mgmt</interface-management-profile></layer3></entry></ethernet></interface>
      </network></entry>
    </devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    for deferred in (False, True):
        sections = reporter.build_preview(analysis, defer_details=deferred)["sections"]
        for section in ("interfaces", "interface_topology"):
            rows = sections[section]
            values = {(row["device_name"], row["name"]): row for row in rows}
            primary = values[("fw-a", "ethernet1/1")]
            assert primary["interface_management_access"] == "HTTPS, SSH, PING"
            assert primary["management_access_protocols"]["http"] == "no"
            assert primary["management_permitted_ips"] == ["192.0.2.0/24"]
            assert values[("fw-a", "ethernet1/1.10")]["interface_management_access"] == "Not configured"
            assert values[("fw-a", "ethernet1/2")]["interface_management_access"] == "Unknown"
            assert values[("fw-a", "ethernet1/2")]["management_profile_resolution"] == "Unresolved"
            assert values[("fw-a", "ethernet1/3")]["interface_management_access"] == "None enabled"
            assert values[("fw-b", "ethernet1/1")]["interface_management_access"] == "HTTP"


def test_pan_compact_report_addresses_protocols_and_excel_parity():
    from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
    from fwmigrate.vendors.palo_alto.model.objects.address import PANAddress
    from fwmigrate.vendors.palo_alto.model.objects.service import PANService, PANServiceProtocol
    from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceResult
    from fwmigrate.vendors.palo_alto.validation.models import PANOSValidationResult

    from fwmigrate.vendors.palo_alto.model.objects.config import PANObjectConfig
    config = PANOSConfig(
        objects=PANObjectConfig(
            addresses=[PANAddress(name="ambiguous", source_path="addresses/ambiguous",
                                  ip_netmask="192.0.2.1", fqdn="example.invalid")],
            services=[PANService(name="multi", source_path="services/multi",
                                 tcp=PANServiceProtocol(port="443"), udp=PANServiceProtocol(port="53"),
                                 sctp=PANServiceProtocol(port="2905"))],
        ),
    )
    from fwmigrate.vendors.palo_alto.relationships import build_relationship_result
    from fwmigrate.vendors.palo_alto.source_accounting import build_source_accounting
    from fwmigrate.vendors.palo_alto.transform import build_transformation_result
    config.source_accounting = build_source_accounting(config)
    relationships = build_relationship_result(config)
    transformations = build_transformation_result(config)
    analysis = PaloAltoSourceResult(
        config,
        relationships,
        transformations,
        PANOSValidationResult(()),
    )
    reporter = PaloAltoSourceReporter()
    preview = reporter.build_preview(analysis)["sections"]
    address = preview["addresses"][0]
    assert address["definition_status"] == "ambiguous"
    assert "192.0.2.1" in address["value"] and "example.invalid" in address["value"]
    service = preview["services"][0]
    assert service["protocol"] == "tcp, udp, sctp"
    assert service["port"] == "TCP: 443; UDP: 53; SCTP: 2905"
    snapshots = []
    for profile in ("fast", "full"):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        output.seek(0)
        workbook = load_workbook(output, read_only=True)
        assert "NAT Rules" not in workbook.sheetnames
        assert "IKE Gateways" not in workbook.sheetnames
        def records(name):
            header, *rows = workbook[name].iter_rows(min_row=3, values_only=True)
            return [dict(zip(header, row)) for row in rows]
        addresses, services = records("Addresses"), records("Services")
        assert addresses[0]["Value"] == address["value"]
        assert addresses[0]["Object ID"] == address["object_id"]
        assert "Description" not in addresses[0]
        assert {(row["Protocol"], row["Destination Port"]) for row in services} == {("tcp", "443"), ("udp", "53"), ("sctp", "2905")}
        snapshots.append((addresses, services))
        workbook.close()
    assert snapshots[0] == snapshots[1]


def test_palo_alto_excel_topology_matches_preview_without_tunnel_parent():
    source = """<config><devices><entry name='fw'><network><interface>
      <ethernet><entry name='ethernet1/1'><layer3><aggregate-group>ae1</aggregate-group></layer3></entry></ethernet>
      <aggregate-ethernet><entry name='ae1'><layer3/></entry></aggregate-ethernet>
      <tunnel><units><entry name='tunnel.1'/></units></tunnel>
    </interface></network></entry></devices></config>"""
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source(source)
    topology = {row["name"]: row for row in reporter.build_preview(analysis)["sections"]["interface_topology"]}
    for profile in ("fast", "full"):
        output = io.BytesIO()
        reporter.export_excel(analysis, output, profile=profile)
        output.seek(0)
        workbook = load_workbook(output)
        sheet = workbook["Interfaces"]
        names = {row[0].value: row[0] for row in sheet.iter_rows(min_row=4)}
        for name in ("ethernet1/1", "ae1", "tunnel.1"):
            cell = names[name]
            assert cell.alignment.indent == topology[name]["topology_depth"]
            assert sheet.row_dimensions[cell.row].outlineLevel == topology[name]["topology_depth"]
        assert names["ae1"].row < names["ethernet1/1"].row
        assert names["tunnel.1"].alignment.indent == 0
        workbook.close()
