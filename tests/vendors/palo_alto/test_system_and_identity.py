from io import BytesIO

from openpyxl import load_workbook

from fwmigrate.vendors.palo_alto.export.excel import export_panos_excel
from fwmigrate.vendors.palo_alto.source_accounting import build_source_accounting
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.web_report import build_panos_preview


HA_LOGGING_SOURCE = """<config><shared><server-profile><netflow><entry name='flow'>
<server><entry name='collector'><host>192.0.2.3</host></entry></server></entry></netflow></server-profile>
<log-settings><syslog><entry name='log'><server><entry name='server'><port>514</port></entry></server></entry></syslog>
<snmptrap><entry name='trap'><version><v3><server><entry name='server'><authpwd>do-not-leak</authpwd><manager>192.0.2.4</manager></entry></server></v3></version></entry></snmptrap>
<system><match-list><entry name='match'><filter>all</filter></entry></match-list></system></log-settings></shared>
<devices><entry name='fw'><network><interface><ethernet><entry name='ethernet1/1'><layer3>
<netflow-profile>flow</netflow-profile><ip><entry name='192.0.2.1/24'/></ip>
<units><entry name='ethernet1/1.1'><netflow-profile>missing</netflow-profile></entry></units>
</layer3></entry></ethernet></interface></network><deviceconfig><high-availability><group><monitoring>
<link-monitoring><link-group><entry name='same'><interface><member>ethernet1/1</member></interface></entry><entry name='same'><future>retain</future></entry></link-group></link-monitoring>
<path-monitoring><path-group><virtual-router><entry name='vr'><destination-ip-group><entry name='dest'><enabled>yes</enabled></entry></destination-ip-group></entry></virtual-router></path-group></path-monitoring>
</monitoring></group></high-availability></deviceconfig></entry></devices></config>"""


def test_identity_xml_reaches_typed_users_groups_and_mappings():
    config = build_panos_config("""<config><shared>
      <local-user><entry name='alice'><disabled>no</disabled><password>secret</password></entry></local-user>
      <local-user-group><entry name='admins'><members><member>alice</member></members></entry></local-user-group>
      <group-mapping><entry name='ldap-groups'><server-profile>ldap-main</server-profile><disabled>no</disabled></entry></group-mapping>
    </shared></config>""")

    user = config.identity.local_users[0]
    group = config.identity.local_user_groups[0]
    mapping = config.identity.group_mappings[0]
    assert user.name == "alice"
    assert user.password_configured is True
    assert group.name == "admins"
    assert group.members == ["alice"]
    assert mapping.name == "ldap-groups"
    assert mapping.server_profile == "ldap-main"


def test_group_mapping_alternate_usernames_preserve_scalar_and_member_list_shapes():
    config = build_panos_config("""<config><shared><group-mapping>
      <entry name='scalar'><alternate-user-name-1>uid</alternate-user-name-1></entry>
      <entry name='list'><alternate-username-1><member>mail</member><member>uid</member></alternate-username-1></entry>
      <entry name='empty'><alternate-username-2/></entry>
    </group-mapping></shared></config>""")

    scalar, listed, empty = config.identity.group_mappings
    assert scalar.alternate_username_1 == "uid"
    assert listed.alternate_username_1 == ["mail", "uid"]
    assert empty.alternate_username_2 is None
    assert "alternate_username_2" in empty.explicit_fields


def test_admin_xml_reaches_typed_administrators_and_roles():
    config = build_panos_config("""<config><shared>
      <administrators><entry name='admin'><role-type>custom</role-type><custom-admin-role>operator</custom-admin-role><password>secret</password></entry></administrators>
      <admin-role><entry name='operator'><role-scope>device</role-scope><permissions><entry><channel>web</channel><permission-path>network</permission-path><setting>read</setting></entry></permissions></entry></admin-role>
    </shared></config>""")

    administrator = config.system.administrators[0]
    role = config.system.admin_roles[0]
    assert administrator.name == "admin"
    assert administrator.role_type == "custom"
    assert administrator.custom_admin_role == "operator"
    assert administrator.password_configured is True
    assert role.name == "operator"
    assert role.role_scope == "device"
    assert role.permissions[0].permission_path == "network"


def test_admin_role_missing_and_empty_permissions_preserve_source_presence():
    config = build_panos_config("""<config><shared><admin-role>
      <entry name='missing'/><entry name='empty'><permissions/></entry>
    </admin-role></shared></config>""")

    missing, empty = config.system.admin_roles
    assert missing.permissions is None
    assert "permissions" not in missing.explicit_fields
    assert empty.permissions == []
    assert "permissions" in empty.explicit_fields


def test_identity_admin_unknown_source_is_retained_separately():
    config = build_panos_config("<config><shared><administrators><entry name='admin'><future-setting>retain-me</future-setting></entry></administrators></shared></config>")
    assert config.system.administrators[0].raw_extra["future-setting"] == "retain-me"


def test_selected_identity_roots_group_mapping_names_and_phash_redaction():
    config = build_panos_config("""<config><shared>
      <mgt-config><users><entry name='ops'><permissions><role-based><deviceadmin>yes</deviceadmin></role-based></permissions><password>ADMIN-SECRET</password></entry></users></mgt-config>
      <local-user-database><user><entry name='alice'><phash>HASH-SECRET</phash></entry></user>
        <user-group><entry name='admins'><user><member>alice</member></user></entry></user-group></local-user-database>
      <group-mapping><entry name='ldap'><use-ldap-for-serialno-check>yes</use-ldap-for-serialno-check>
        <group-object><member>objectClass</member></group-object><group-member><member>member</member></group-member><group-name><member>cn</member></group-name>
        <user-object><member>person</member></user-object><user-name><member>uid</member></user-name><user-email><member>mail</member></user-email><group-email><member>groupMail</member></group-email>
        <alternate-user-name-1>uid</alternate-user-name-1><alternate-user-name-2>mail</alternate-user-name-2><alternate-user-name-3>cn</alternate-user-name-3>
        <container-object><member>organizationalUnit</member></container-object><last-modify-attr>modifyTimestamp</last-modify-attr><group-include-list><member>CN=NetOps</member></group-include-list>
      </entry></group-mapping>
    </shared></config>""")
    admin, = config.system.administrators
    user, = config.identity.local_users
    group, = config.identity.local_user_groups
    mapping, = config.identity.group_mappings
    assert (admin.role_type, admin.built_in_role, admin.password_configured) == ("built-in", "deviceadmin", True)
    assert user.password_configured is True
    assert group.members == ["alice"]
    assert mapping.ldap_serial_number_check == "yes"
    assert mapping.group_object_attributes == ["objectClass"]
    assert mapping.group_member_attributes == ["member"]
    assert mapping.group_name_attributes == ["cn"]
    assert mapping.user_object_attributes == ["person"]
    assert mapping.user_name_attributes == ["uid"]
    assert mapping.user_email_attributes == ["mail"]
    assert mapping.group_email_attributes == ["groupMail"]
    assert mapping.alternate_username_1 == "uid" and mapping.alternate_username_3 == "cn"
    assert mapping.container_object_attributes == ["organizationalUnit"]
    assert mapping.last_modify_attribute == "modifyTimestamp"
    assert mapping.group_include_list == ["CN=NetOps"]


def test_admin_custom_role_subtree_is_preserved_without_guessing_profile_leaf():
    config = build_panos_config("""<config><shared><mgt-config><users><entry name='ops'>
      <permissions><role-based><custom><role-profile>ops-profile</role-profile></custom></role-based></permissions>
    </entry></users></mgt-config></shared></config>""")
    admin, = config.system.administrators
    assert admin.role_type == "custom"
    assert admin.custom_admin_role is None
    assert admin.raw_extra["permissions"]["role-based"]["custom"]["role-profile"] == "ops-profile"


def test_selected_admin_role_nested_channel_permissions_keep_order_and_values():
    config = build_panos_config("""<config><shared><admin-role><entry name='ops'><role><device>
      <webui><policies><security>read-only</security></policies></webui>
      <xmlapi><objects><addresses>enable</addresses></objects></xmlapi>
      <restapi><network><interfaces>disable</interfaces></network></restapi>
      <cli><config>read-only</config></cli>
    </device></role></entry></admin-role></shared></config>""")
    role, = config.system.admin_roles
    assert role.role_scope == "device"
    assert [(item.channel, item.permission_path, item.setting, item.value) for item in role.permissions] == [
        ("webui", "policies", "security", "read-only"),
        ("xmlapi", "objects", "addresses", "enable"),
        ("restapi", "network", "interfaces", "disable"),
        ("cli", None, "config", "read-only"),
    ]


def test_nested_accounting_and_reports_preserve_occurrence_and_secrets():
    analysis = PaloAltoSourceReporter().analyze_source(HA_LOGGING_SOURCE)
    coverage = {row.domain: row for row in analysis.accounting.coverage}
    domains = ("ha_link_monitor_group", "ha_path_monitor_virtual_router", "ha_path_monitor_destination_group",
               "syslog_server", "snmptrap_server", "netflow_server", "log_category_match_list", "interface_ipv4_address")
    for domain in domains:
        row = coverage[domain]
        assert row.status == "EXTRACTED" and row.typed_objects == row.source_records > 0
    assert coverage["ha_link_monitor_group"].source_records == 2
    refs = {ref.owner_name: ref for ref in analysis.derived.reference_resolutions if ref.owner_field == "netflow_profile"}
    assert refs["ethernet1/1"].status == "RESOLVED"
    assert refs["ethernet1/1.1"].status == "UNRESOLVED"
    preview = build_panos_preview(analysis)
    assert "do-not-leak" not in str(preview)
    preview_coverage = {row["domain"]: row for row in preview["extraction_coverage"]}
    output = BytesIO()
    export_panos_excel(analysis, output, profile="full")
    book = load_workbook(BytesIO(output.getvalue()), read_only=True, data_only=True)
    rows = list(book["Extraction Coverage"].values)
    header = next(row for row in rows if "Source Domain" in row)
    excel_coverage = {row[header.index("Source Domain")]: dict(zip(header, row)) for row in rows[rows.index(header) + 1:] if row[header.index("Source Domain")]}
    for domain in domains:
        assert preview_coverage[domain]["typed_objects"] == excel_coverage[domain]["Typed Objects"] == coverage[domain].typed_objects
    rows = list(book["Interfaces"].values)
    header = next(row for row in rows if "NetFlow Profile" in row)
    assert any(len(row) > header.index("NetFlow Profile") and row[header.index("NetFlow Profile")] == "flow" for row in rows)
    assert "do-not-leak" not in str(list(book["SNMP Trap Profiles"].values))
    analysis.config.system.ha_configs[0].group["monitoring"]["link-monitoring"]["link-group"]["entry"].pop()
    accounting = build_source_accounting(analysis.config, analysis.derived)
    records = [row for row in analysis.config.source_inventory if row.source_path.endswith("link-group/entry")]
    assert [accounting.inventory_status(row) for row in records] == ["EXTRACTED", "SOURCE_ONLY"]
