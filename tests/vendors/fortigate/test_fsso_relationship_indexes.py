from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.identity.fsso import FGFSSOGroup
from fwmigrate.vendors.fortigate.model.identity.user import FGUserGroup
from fwmigrate.vendors.fortigate.relationships.dependencies import (
    build_relationship_context,
)
from fwmigrate.vendors.fortigate.relationships.identity import (
    FSSOGroupEvidence,
    build_fsso_group_evidence,
)
from fwmigrate.vendors.fortigate.relationships.references import build_reference_index


def test_empty_fsso_projection_does_not_scan_reference_occurrences():
    config = FortiGateConfig()
    references = build_reference_index(config)

    class UnreadOccurrences:
        def __init__(self):
            self.references = references

        @property
        def occurrences(self):
            raise AssertionError("empty FSSO projection should not scan occurrences")

    assert build_fsso_group_evidence(config, references, UnreadOccurrences()) == ()


def test_fsso_reverse_indexes_preserve_scope_duplicates_and_policy_ids():
    config = FortiGateConfig(
        identity={
            "fsso_groups": [
                FGFSSOGroup(name="team", vdom="root", server_name="missing-server"),
            ],
            "user_groups": [
                FGUserGroup(name="staff", vdom="root", members=["team", "team"]),
                FGUserGroup(name="staff", vdom="root", members=["team"]),
                FGUserGroup(name="staff", vdom="blue", members=["team"]),
            ],
        },
        firewall={
            "firewall_policies": [
                FGFirewallPolicy(policy_id=9, vdom="root", groups=["staff", "staff"]),
                FGFirewallPolicy(policy_id=3, vdom="root", groups=["staff"]),
                FGFirewallPolicy(policy_id=9, vdom="root", groups=["staff"]),
                FGFirewallPolicy(policy_id=1, vdom="blue", groups=["staff"]),
                FGFirewallPolicy(policy_id=5, vdom="root", groups=["unlinked"]),
            ],
        },
    )
    references = build_reference_index(config)
    context = build_relationship_context(config, references)
    work_counts = {}

    actual = build_fsso_group_evidence(
        config, references, context, work_counts=work_counts
    )

    assert actual == (
        FSSOGroupEvidence(
            name="team",
            vdom="root",
            server_name="missing-server",
            server_resolution="Missing",
            user_groups=("staff", "staff"),
            policy_ids=(3, 9),
        ),
    )
    assert work_counts == {
        "fsso_groups_processed": 1,
        "relationship_occurrences_scanned": len(context.occurrences),
        "membership_occurrences_indexed": 4,
        "policy_group_occurrences_indexed": 6,
        "firewall_policy_objects_indexed": 5,
        "firewall_policy_candidates_scanned": 0,
        "policy_group_occurrences_visited": 0,
    }
