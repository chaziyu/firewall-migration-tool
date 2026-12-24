from types import SimpleNamespace
import pytest
from fwmigrate.conversion.palo_alto_to_checkpoint.planning.nat import _object
from fwmigrate.conversion.palo_alto_to_cisco_ftd.planning.nat import _ref

def test_checkpoint_nat_address_is_exact_and_uid_bound():
    row = SimpleNamespace(source_name="host", family="address", blockers=(), key="a",
        settings=(("management_operation", {"path": "/web_api/add-host", "request_body_template": {"ipv4-address": "192.0.2.10"}}),))
    assert _object(["host"], [row])[1]["ipv4-address"] == "192.0.2.10"
    with pytest.raises(ValueError):
        _object(["host"], [row, row])
    with pytest.raises(ValueError):
        _object(["any"], [row])

def test_fmc_nat_reference_is_type_and_id_bound():
    row = SimpleNamespace(source_name="net", family="address", blockers=(), key="a",
                          settings=(("fmc_type", "Network"),))
    assert _ref(["net"], [row], "address")[1] == {"id": {"$response_binding": "a.id"}, "type": "Network"}
    with pytest.raises(ValueError):
        _ref(["net"], [row, row], "address")
    with pytest.raises(ValueError):
        _ref(["net"], [row], "zone")

def test_checkpoint_ordered_hide_nat_and_unsupported_rule_blocking():
    from fwmigrate.vendors.palo_alto.source_model import PANScope, pan_scope_identity
    from fwmigrate.vendors.palo_alto.model.nat import PANNATRule, PANDynamicIPAndPortTranslation
    from fwmigrate.conversion.palo_alto_to_checkpoint.options import CPMigrationOptions
    from fwmigrate.conversion.palo_alto_to_checkpoint.planning.nat import plan_nat
    scope = PANScope(kind="vsys", name="vsys1", device_name="fw")
    options = CPMigrationOptions(source_scope=pan_scope_identity(scope), management_target="manager",
        management_domain="domain", management_api_version="1.8.1", policy_package="new-package",
        install_on=("gateway",))
    def address(name, path, body):
        return SimpleNamespace(source_name=name, family="address", key=name, blockers=(),
            settings=(("management_operation", {"path":path, "request_body_template":body}),))
    objects = [address("inside", "/web_api/add-network", {"subnet4":"10.0.0.0","mask-length4":24}),
               address("public", "/web_api/add-host", {"ipv4-address":"192.0.2.10"})]
    rule = PANNATRule(name="hide", source_path="nat/hide", scope=scope, source_order=1,
        rulebase_position="local", disabled="no", from_zones=["any"], to_zones=["any"], source=["inside"],
        destination=["any"], service="any", source_translation=PANDynamicIPAndPortTranslation(
            translation_type="dynamic-ip-and-port", translated_addresses=["public"]))
    rows = plan_nat(SimpleNamespace(nat_rules=[rule]), scope, options, objects, [])
    assert not rows[0].blockers
    assert dict(rows[0].settings)["management_operation"]["request_body_template"]["method"] == "hide"
    other = rule.model_copy(update={"name":"other", "source_order":2, "source_path":"nat/other"})
    rows = plan_nat(SimpleNamespace(nat_rules=[other,rule]), scope, options, objects, [])
    assert all(not row.blockers for row in rows)
    assert rows[0].key in rows[1].dependencies
    assert dict(rows[1].settings)["management_operation"]["request_body_template"]["position"] == {"below": {"$response_binding": rows[0].key + ".uid"}}
    other = other.model_copy(update={"service": "tcp-443"})
    assert all(row.blockers for row in plan_nat(SimpleNamespace(nat_rules=[rule,other]), scope, options, objects, []))

def test_fmc_new_nat_policy_id_binding_and_multiple_rule_blocking():
    from fwmigrate.vendors.palo_alto.source_model import PANScope, pan_scope_identity
    from fwmigrate.vendors.palo_alto.model.nat import PANNATRule, PANDynamicIPAndPortTranslation
    from fwmigrate.conversion.palo_alto_to_cisco_ftd.options import FTDMigrationOptions
    from fwmigrate.conversion.palo_alto_to_cisco_ftd.planning.nat import plan_nat
    scope = PANScope(kind="vsys", name="vsys1", device_name="fw")
    domain = "00000000-0000-0000-0000-000000000001"
    options = FTDMigrationOptions(source_scope=pan_scope_identity(scope), domain_id=domain,
        manager_target="fmc.example", policy_name="new-acp", target_device_name="device")
    def obj(name, family, kind):
        return SimpleNamespace(source_name=name, family=family, key=name, blockers=(), settings=(("fmc_type", kind),))
    objects = [obj("inside","zone","SecurityZone"), obj("outside","zone","SecurityZone"), obj("lan","address","Network")]
    rule = PANNATRule(name="pat", source_path="nat/pat", scope=scope, source_order=1, rulebase_position="local",
        disabled="no", from_zones=["inside"], to_zones=["outside"], source=["lan"], destination=["any"], service="any",
        source_translation=PANDynamicIPAndPortTranslation(translation_type="dynamic-ip-and-port", interface="ethernet1/2", ip="192.0.2.10"))
    source = SimpleNamespace(nat_rules=[rule], zones=[SimpleNamespace(scope=scope,name="inside",members=["ethernet1/1"]),
        SimpleNamespace(scope=scope,name="outside",members=["ethernet1/2"])],
        interfaces=[SimpleNamespace(scope=scope,name="ethernet1/2",raw_extra={},mode="layer3",ipv4_addresses=["192.0.2.10/24"])])
    container, pat = plan_nat(source, scope, options, domain, objects, [])
    assert container.family == "nat_policy" and not pat.blockers
    op = dict(pat.settings)["fmc_operation"]
    assert container.key in pat.dependencies
    assert op["request_body_template"]["interfaceInTranslatedSource"] is True
    assert container.key + ".id" in op["path"]
    source.nat_rules.append(rule.model_copy(update={"name":"other","source_path":"nat/other","source_order":2}))
    assert all(row.blockers for row in plan_nat(source, scope, options, domain, objects, []))
