"""Identity consumer navigation uses existing unique report identities."""
from fwmigrate.source_reporting.address_presentation import address_object_id
from fwmigrate.source_reporting.identity import identity_projection
from fwmigrate.vendors.fortigate.derived import build_derived_views
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config


def test_fortigate_identity_group_policy_consumers():
    source = """config user group
    edit "remote-users"
        set member "missing-user"
    next
end
config firewall policy
    edit 7
        set name "remote-access"
        set groups "remote-users"
        set action accept
    next
end
"""
    config = extract_fortigate_config(parse_fortigate_config(source)).config
    projection = identity_projection("fortigate", config, build_derived_views(config))
    group = config.identity.user_groups[0]
    policy = config.firewall.firewall_policies[0]
    row = projection["user_groups"][0]
    edge, = row["identity_consumers"]
    assert edge["section"] == "policies"
    assert edge["resolution_status"] == "Resolved"
    assert edge["object_id"] == address_object_id(("fortigate", policy.vdom, "firewall policy", policy.policy_id, 0))
    assert group.vdom == policy.vdom
    assert row["identity_reference_count"] == 1
    assert row["identity_unresolved_count"] >= 1

    # Duplicating the policy identity must remove the navigation target without
    # hiding either observed reference occurrence.
    duplicate = config.model_copy(update={
        "firewall": config.firewall.model_copy(update={"firewall_policies": [policy, policy.model_copy()]})
    })
    patch = identity_projection("fortigate", duplicate, build_derived_views(duplicate))["user_groups"][0]
    assert len(patch["identity_consumers"]) == 2
    assert all(edge["object_id"] is None for edge in patch["identity_consumers"])
