from fwmigrate.source_reporting.address_presentation import address_object_id
from fwmigrate.vendors.palo_alto.identity import source_identity
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.where_used import search_paloalto_where_used


def test_application_search_navigates_to_report_identity_and_finds_policy_use():
    config = build_panos_config("""<config><shared>
      <application><entry name="custom-chat"><category>collaboration</category></entry></application>
      <application-group><entry name="chat-group"><members><member>custom-chat</member></members></entry></application-group>
      <pre-rulebase><security><rules><entry name="allow-chat"><application><member>custom-chat</member></application>
      <action>allow</action></entry></rules></security></pre-rulebase>
    </shared></config>""")
    result = search_paloalto_where_used(config, "custom-chat")
    categories = {item["key"]: item for item in result["categories"]}
    app = categories["applications"]["rows"][0]
    assert app["navigation"] == {
        "section": "applications",
        "id": address_object_id(("palo_alto", *source_identity(config.objects.custom_applications[0]))),
    }
    policy = categories["policies"]["rows"][0]
    assert "application 'custom-chat'" in policy["match_reason"]
    assert policy["navigation"]["id"] == address_object_id(("palo_alto", "policy", *source_identity(config.firewall.security_rules[0])))
