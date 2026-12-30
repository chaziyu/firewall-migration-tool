"""The broken-reference API is a projection of canonical occurrences."""

from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.model.identity.user import FGUserGroup
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress
from fwmigrate.vendors.fortigate.relationships.dependencies import (
    build_relationship_context,
)
from fwmigrate.vendors.fortigate.relationships.references import (
    BrokenReference,
    ReferenceKind,
    build_reference_index,
    collect_broken_references,
)


def test_findings_and_callbacks_project_ordered_occurrence_outcomes(monkeypatch):
    policy = FGFirewallPolicy(
        policy_id=71,
        name="projection-policy",
        vdom="root",
        srcaddr=["present", "missing", "duplicate", "present", "all"],
    )
    config = FortiGateConfig(
        objects={
            "addresses": [
                FGAddress(name="present", vdom="root"),
                FGAddress(name="duplicate", vdom="root"),
                FGAddress(name="duplicate", vdom="root"),
            ],
        },
        firewall={"firewall_policies": [policy]},
        identity={
            "user_groups": [
                FGUserGroup(
                    name="local-group", vdom="root", members=["unresolved-fsso-name"]
                ),
            ],
        },
    )
    references = build_reference_index(config)
    context = build_relationship_context(config, references)

    # If the collector tried to enumerate occurrences again, it would fail here.
    import fwmigrate.vendors.fortigate.relationships.dependencies as dependencies

    def reject_second_enumeration(*args, **kwargs):
        raise AssertionError("collector must use the supplied occurrence context")

    monkeypatch.setattr(
        dependencies, "iter_reference_occurrences", reject_second_enumeration
    )
    reference_index_type = type(references)
    resolve = reference_index_type.resolve
    resolved_queries = []

    def count_resolve(self, **kwargs):
        resolved_queries.append(kwargs)
        return resolve(self, **kwargs)

    monkeypatch.setattr(reference_index_type, "resolve", count_resolve)
    callbacks = []
    actual = collect_broken_references(
        config,
        index=references,
        context=context,
        on_reference=lambda vdom, name: callbacks.append((vdom, name)),
    )

    expected = []
    for occurrence in context.occurrences:
        if occurrence.callback_enabled:
            callbacks_for_occurrence = (occurrence.source_vdom, occurrence.reference)
            # Append in occurrence order, including resolved references.
            assert callbacks_for_occurrence in callbacks
        resolution = context.resolve_occurrence(occurrence)
        if resolution.status.value != "Resolved" and occurrence.report_broken_reference:
            expected.append(
                BrokenReference(
                    source_kind=occurrence.source_kind,
                    source_vdom=occurrence.source_vdom,
                    source_name=occurrence.source_name,
                    source_field=occurrence.source_field,
                    reference=occurrence.reference,
                    expected_kinds=occurrence.allowed_kinds,
                    resolution_status=resolution.status.value,
                )
            )

    assert actual == expected
    assert callbacks == [
        ("root", "present"),
        ("root", "missing"),
        ("root", "duplicate"),
        ("root", "present"),
        ("root", "all"),
    ]
    assert actual == [
        BrokenReference(
            source_kind="policy",
            source_vdom="root",
            source_name="projection-policy",
            source_field="srcaddr",
            reference="missing",
            expected_kinds=(
                ReferenceKind.ADDRESS,
                ReferenceKind.ADDRESS_GROUP,
                ReferenceKind.WILDCARD_FQDN,
                ReferenceKind.EXTERNAL_ADDRESS,
            ),
            resolution_status="Missing",
        ),
        BrokenReference(
            source_kind="policy",
            source_vdom="root",
            source_name="projection-policy",
            source_field="srcaddr",
            reference="duplicate",
            expected_kinds=(
                ReferenceKind.ADDRESS,
                ReferenceKind.ADDRESS_GROUP,
                ReferenceKind.WILDCARD_FQDN,
                ReferenceKind.EXTERNAL_ADDRESS,
            ),
            resolution_status="Ambiguous",
        ),
    ]
    assert len(resolved_queries) == context.resolution_count
    assert sum(query["name"] == "present" for query in resolved_queries) == 1

    fsso_membership = next(
        item
        for item in context.occurrences
        if item.source_field == "members" and item.source_kind == "user_group"
    )
    assert fsso_membership.report_broken_reference is False
    assert fsso_membership.callback_enabled is False
    assert fsso_membership not in [
        item for item in context.occurrences if item.callback_enabled
    ]
