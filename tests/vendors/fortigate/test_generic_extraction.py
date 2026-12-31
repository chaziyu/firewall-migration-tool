"""Source contracts for direct model-driven section extraction."""

from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.extraction.registry import SECTION_REGISTRY
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


def test_generic_edits_keep_scope_aliases_and_allocation_identity():
    assert SECTION_REGISTRY["firewall service group"].handler is None
    assert SECTION_REGISTRY["firewall policy"].handler is None
    source = """config vdom
 edit tenant
  config firewall service group
   edit group
    set member first
   next
   edit group
    append member second
   next
  end
  config firewall policy
   edit 0
    set name first
   next
   edit 0
    set name second
   next
   edit bad
    set name invalid
   next
  end
 next
end
"""
    config = extract_fortigate_config(parse_fortigate_config(source)).config
    group = config.objects.service_groups[0]
    assert group.members == ["first", "second"]
    assert group.source_scope.vdom == "tenant"
    policies = config.firewall.firewall_policies
    assert [(p.policy_id, p.name, p.source_key) for p in policies] == [
        (0, "first", "0"), (0, "second", "0"), (None, "invalid", "bad"),
    ]
    assert policies[-1].raw_extra["unparsed_policy_id"] == "bad"


def test_generic_secret_and_unknown_cli_evidence():
    assert SECTION_REGISTRY["user ldap"].handler is None
    source = """config user ldap
 edit directory
  set port invalid
  set password synthetic-marker
  set future-option test-value
  unset secure
 next
end
"""
    result = extract_fortigate_config(parse_fortigate_config(source))
    server = result.config.identity.ldap_servers[0]
    assert server.password_configured is True
    assert server.raw_extra["unparsed_port"] == "invalid"
    assert server.raw_extra["future-option"] == "test-value"
    assert "secure" in server.unset_fields
    assert "synthetic-marker" not in repr(result)
