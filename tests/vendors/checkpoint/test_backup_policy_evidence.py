"""Synthetic checks for native backup policy and topology evidence."""

import io

from fwmigrate.collection.checkpoint.backup_mgmt import _build_eli_tree, build_management_responses
from fwmigrate.collection.checkpoint.backup_sql import _scan, _select_revisions
from fwmigrate.vendors.checkpoint.extraction.policy import (
    extract_https_rulebase, extract_implied_rulebase, extract_mobile_rulebase, extract_threat_rulebase,
)
from fwmigrate.vendors.checkpoint.model.gaia import CPVTI
from fwmigrate.vendors.checkpoint.model.gateway import CPGateway
from fwmigrate.vendors.checkpoint.model.source import CheckPointConfig
from fwmigrate.vendors.checkpoint.model.vpn import CPVPNCommunity
from fwmigrate.vendors.checkpoint.models import CheckPointResponse
from fwmigrate.vendors.checkpoint.relationships.vpn_topology import build_vpn_topology
from fwmigrate.vendors.checkpoint.transform.vpn import transform_vpn
from fwmigrate.vendors.checkpoint.relationships.references import build_reference_index

DOMAIN = "41e821a0-3720-11e3-aa6e-0800200c9fde"


def uid(number):
    return f"10000000-0000-0000-0000-{number:012d}"


def row(number, **fields):
    return {"objid": uid(number), "domainid": DOMAIN, **fields}


def test_copy_scalar_join_fields_and_editing_sessions():
    rev = f"{DOMAIN}\t0\t-1\t1\t10\tf"
    dump = (
        "\\connect cpm\n"
        "COPY domainversion (domainid, currentversion) FROM stdin;\n"
        f"{DOMAIN}\t5\n\\.\n"
        "COPY accessctrlrule_data (objid, domainid, dlesession, editingsession, fromversion, toversion, deleted) FROM stdin;\n"
        f"{uid(1)}\t{rev}\n\\.\n"
        "COPY dleobjectderef_data (objid, domainid, dlesession, editingsession, fromversion, toversion, deleted) FROM stdin;\n"
        f"{uid(2)}\t{rev}\n\\.\n"
        "COPY ct_nat_rule_install_on_targets_data (owner_id, installontargets, domainid, dlesession, editingsession, fromversion, toversion, deleted) FROM stdin;\n"
        f"{uid(3)}\t{uid(4)}\t{rev}\n\\.\n"
        "COPY ct_threat_rule_src_field_srcs_data (owner_id, srcs, domainid, dlesession, editingsession, fromversion, toversion, deleted) FROM stdin;\n"
        f"{uid(5)}\t{uid(6)}\t{rev}\n\\.\n"
        "COPY dleconvertedobject_data (domainid, dlesession, editingsession, fromversion, toversion, deleted) FROM stdin;\n"
        f"{DOMAIN}\t0\t42\t1\t10\tf\n\\.\n"
    ).encode()
    rows, totals, buckets = _scan(io.BytesIO(dump))
    active, summary = _select_revisions(rows, totals, buckets)
    assert active["ct_nat_rule_install_on_targets_data"][0]["installontargets"] == uid(4)
    assert active["ct_threat_rule_src_field_srcs_data"][0]["srcs"] == uid(6)
    counts = next(r for r in summary if r["name"] == "dleconvertedobject_data")
    assert counts["exclusive_candidate_rows"] == 0


def test_revision_boundary_is_reported_and_overlapping_candidates_are_withheld():
    current = row(1, dlesession="0", fromversion="5", toversion="10", deleted="f")
    previous = dict(current, fromversion="1", toversion="5")
    versions = {"domainid": DOMAIN, "currentversion": "5"}
    active, summary = _select_revisions(
        {"domainversion": [versions], "test": [current, previous]},
        {"domainversion": 1, "test": 2}, {},
    )
    assert active["test"] == [current]
    assert summary[-1]["boundary_conflicting_identities"] == 1
    active, summary = _select_revisions(
        {"domainversion": [versions], "test": [current, previous, dict(current)]},
        {"domainversion": 1, "test": 3}, {},
    )
    assert active["test"] == []
    assert any(r["type"] == "backup-revision-conflict" for r in summary)


def test_missing_sections_do_not_promote_children_and_unnamed_sections_are_retained():
    placements = [
        {"objid": uid(1), "entity": uid(2), "entitytype": "SECTION"},
        {"objid": uid(3), "entity": uid(4), "entitytype": "RULE", "parenteli": uid(1)},
        {"objid": uid(5), "entity": uid(6), "entitytype": "SECTION"},
        {"objid": uid(7), "entity": uid(8), "entitytype": "RULE", "parenteli": uid(5)},
    ]
    diagnostics = {}
    tree = _build_eli_tree(placements, {uid(6): {}}, {uid(4): {}, uid(8): {"objid": uid(8)}},
                           "access-section", lambda r, p, n: {"uid": r["objid"]}, diagnostics=diagnostics)
    assert len(tree) == 1
    assert tree[0]["uid"] == uid(6)
    assert tree[0]["rulebase"][0]["uid"] == uid(8)
    assert diagnostics["missing_section"] == 1
    assert diagnostics["unreachable_placement"] == 1


def test_https_and_exception_rulebases_keep_fields_and_scope():
    active = {
        "tlsinspectionrulebase_data": [row(1, name="HTTPS")],
        "tlsrulebasesection_data": [row(2, name="Section")],
        "tlsrule_data": [row(3, name="Inspect rule", action=uid(4), srcs=[uid(5)], dsts=[uid(5)],
                             svcs=[uid(6)], sitecategories=[uid(7)], blades=[uid(8)],
                             installontargets=[uid(5)], src_negated="f", app_negated="t", num="0")],
        "rulebaseaction_data": [row(4, name="Inspect")],
        "dleobjectderef_data": [row(5, name="Host", cpmitype="host", cpmitable="network_objects")],
        "threatexceptionrulebase_data": [row(10, name="Exceptions")],
        "threatexceptionrule_data": [row(11, name="Exception", srcs_negated="t")],
        "ct_threat_exception_rule_src_field_srcs_data": [{"domainid": DOMAIN, "owner_id": uid(11), "srcs": uid(5)}],
        "rulebaseentitylocalinstance_data": [
            row(20, owner=uid(1), entity=uid(2), entitytype="SECTION"),
            row(21, owner=uid(1), entity=uid(3), entitytype="RULE", parenteli=uid(20), parententity=uid(2),
                position_=".Z", enabled="t", effectivelyenabled="f"),
            row(22, owner=uid(10), entity=uid(11), entitytype="RULE", enabled="t"),
        ],
    }
    responses = build_management_responses(active)
    https = next(r for r in responses if r["command"] == "show-https-rulebase")
    records = extract_https_rulebase(CheckPointResponse.model_validate(https))
    rule = next(item for bucket, item in records if bucket == "https_inspection_rules")
    assert rule.section_path == ["Section"]
    assert rule.action.name == "Inspect"
    assert rule.service[0].uid == uid(6)
    assert rule.site_categories[0].uid == uid(7)
    assert rule.site_category_negate is True
    assert rule.enabled is False
    assert rule.backup_position == ".Z"
    assert rule.raw_extra["backup-placement-uid"] == uid(21)
    exception = next(r for r in responses if r["command"] == "show-threat-rule-exception-rulebase")
    records = extract_threat_rulebase(CheckPointResponse.model_validate(exception))
    rule = next(item for bucket, item in records if bucket == "threat_rule_exceptions")
    assert rule.source[0].uid == uid(5)
    assert rule.source_negate is True
    assert rule.package is None


def test_vpn_roles_are_membership_and_vti_correlation_requires_both_devices():
    first = CPGateway(uid=uid(1), name="Center", domain_uid=DOMAIN)
    second = CPGateway(uid=uid(2), name="Satellite", domain_uid=DOMAIN)
    third = CPGateway(uid=uid(3), name="Other", domain_uid=DOMAIN)
    community = CPVPNCommunity(uid=uid(4), domain_uid=DOMAIN, community_type="star",
                               participating_gateways=[uid(1)], center=[uid(1)], satellites=[uid(2)])
    vtis = [CPVTI(uid=uid(5), domain_uid=DOMAIN, gateway=uid(1), peer=uid(2)),
            CPVTI(uid=uid(6), domain_uid=DOMAIN, gateway=uid(1), peer=uid(3)),
            CPVTI(uid=uid(7), domain_uid=DOMAIN, gateway=uid(1), peer=uid(99)),
            CPVTI(uid=uid(8), domain_uid=DOMAIN, gateway=uid(1))]
    config = CheckPointConfig(gateways=[first, second, third], vpn_communities=[community], vtis=vtis)
    references = build_reference_index(config)
    topology = build_vpn_topology(config, references)
    assert topology.communities[0].members == (first, second)
    assert topology.vtis[0].matching_communities == (community,)
    assert topology.vtis[0].correlation_basis == "shared-community-membership"
    assert all(not v.matching_communities for v in topology.vtis[1:])
    views = transform_vpn(topology, references).views
    assert views[0].route_based is None
    assert views[0].issues[0].relationship_status == "candidate"


def test_implied_and_mobile_rules_keep_separate_policy_evidence():
    active = {
        "impliedrulebase_data": [row(1, name="Implied")],
        "impliedsection_data": [row(2, name="Section")],
        "impliedrule_data": [row(3, name="Implicit", impliedposition="17", srcs=[uid(9)],
                                 services=[uid(10)], ruleactionsetting_action=uid(11))],
        "mobileprofilerulebase_data": [row(4, name="Mobile")],
        "mobileprofilerule_data": [row(5, name="Profile", type="profile", condition="match",
                                       mobileprofile=uid(12), usergroups=[uid(13)], implied="t")],
        "rulebaseaction_data": [row(11, name="Accept")],
        "rulebaseentitylocalinstance_data": [
            row(20, owner=uid(1), entity=uid(2), entitytype="SECTION"),
            row(21, owner=uid(1), entity=uid(3), entitytype="RULE", parenteli=uid(20), parententity=uid(2)),
            row(22, owner=uid(4), entity=uid(5), entitytype="RULE", enabled="t"),
        ],
    }
    responses = build_management_responses(active)
    implied = next(r for r in responses if r["command"] == "backup/implied-rulebase")
    mobile = next(r for r in responses if r["command"] == "backup/mobile-profile-rulebase")
    rule = next(item for bucket, item in extract_implied_rulebase(CheckPointResponse.model_validate(implied))
                if bucket == "implied_rules")
    assert rule.position_code == "17"
    assert rule.section_uids == [uid(2)]
    assert rule.action.name == "Accept"
    assert rule.backup_ordering == "unverified"
    rule = next(item for bucket, item in extract_mobile_rulebase(CheckPointResponse.model_validate(mobile))
                if bucket == "mobile_access_rules")
    assert rule.policy_kind == "mobile-profile"
    assert rule.mobile_profile.uid == uid(12)
    assert rule.user_groups[0].uid == uid(13)
    assert rule.implied is True


def test_community_link_schema_only_assigns_explicit_unbroken_device_roles():
    active = {
        "dleobjectderef_data": [
            row(1, name="Community", cpmitype="intranet_community", cpmitable="communities"),
            row(2, name="Center", cpmitype="gateway", cpmitable="network_objects"),
            row(3, name="Other", cpmitype="gateway", cpmitable="network_objects"),
        ],
        "linkschema": [row(4, sourcefieldspath="centerGateways"), row(5, sourcefieldspath="participantUsersGroups")],
        "link_data": [
            {"domainid": DOMAIN, "sourceobjectid": uid(1), "destinationobjectid": uid(2), "linkschemaid": uid(4), "broken": "f"},
            {"domainid": DOMAIN, "sourceobjectid": uid(1), "destinationobjectid": uid(3), "linkschemaid": uid(5), "broken": "f"},
            {"domainid": DOMAIN, "sourceobjectid": uid(1), "destinationobjectid": uid(3), "linkschemaid": uid(4), "broken": "t"},
        ],
    }
    response = next(r for r in build_management_responses(active) if r["command"] == "show-vpn-communities")
    community = response["data"]["objects"][0]
    assert [r["uid"] for r in community["center"]] == [uid(2)]
    assert "community-type" not in community
    assert [r["role"] for r in community["backup-community-links"]] == ["center", "unverified", "unverified"]


def test_missing_package_layer_link_is_preserved_as_unresolved():
    active = {
        "policypackage_data": [row(1, accesspolicycontainer=uid(2))],
        "accesspolicycontainer_data": [row(2, accesspolicy=uid(3))],
        "accesspolicy_data": [row(3)],
        "ct_policy_with_layers_layers_data": [{"domainid": DOMAIN, "owner_id": uid(3),
                                               "layers": uid(4), "layer_order": "0"}],
        "accessctrlrulebase_data": [{"domainid": "other", "objid": uid(4), "name": "Other scope"}],
    }
    diagnostics = []
    responses = build_management_responses(active, diagnostics=diagnostics)
    package = next(r for r in responses if r["command"] == "show-packages")["data"]["objects"][0]
    assert package["access-layers"][0]["uid"] == uid(4)
    assert package["access-layers"][0]["backup-layer-link-status"] == "missing-in-scope"
    assert any(d.get("target_uid") == uid(4) for d in diagnostics)
    assert not any(r["command"] == "show-access-rulebase" for r in responses)
