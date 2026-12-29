"""Synthetic checks for native backup policy and topology evidence."""

import io

from fwmigrate.collection.checkpoint.backup_mgmt import _build_eli_tree, build_management_responses
from fwmigrate.collection.checkpoint.backup_sql import (
    MAX_SCHEMA_COLUMN_NAMES_TOTAL, MAX_SCHEMA_TABLE_BLOCKS, _scan, _select_revisions, read_management_bundle,
)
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


def test_threat_rule_exception_reference_matches_scoped_rulebase_without_inventing_rules():
    other_domain = "41e821a0-3720-11e3-aa6e-0800200c9fdf"
    active = {
        "threatrulebase_data": [row(1, name="Threat")],
        "threatrule_data": [
            row(2, exceptions=uid(10)), row(3, exceptions=uid(11)),
            row(4, exceptions=uid(12)), row(5, exceptions=uid(13)),
            row(6), row(7, exceptions="invalid"),
        ],
        "threatexceptionrulebase_data": [
            row(10, name="Empty exception rulebase"),
            {**row(11), "domainid": other_domain},
            row(12), row(12),
        ],
        # An exception group identity does not establish rulebase ownership.
        "threatexceptionsgroup_data": [row(13)],
        "rulebaseentitylocalinstance_data": [
            row(20 + n, owner=uid(1), entity=uid(n), entitytype="RULE")
            for n in range(2, 8)
        ],
    }
    responses = build_management_responses(active)
    response = next(r for r in responses if r["command"] == "show-threat-rulebase")
    rules = {
        item.uid: item for bucket, item in extract_threat_rulebase(CheckPointResponse.model_validate(response))
        if bucket == "threat_rules"
    }
    evidence = rules[uid(2)].backup_exception_rulebase_evidence
    assert evidence == {
        "source-field": "threatrule_data.exceptions",
        "target-table": "threatexceptionrulebase_data",
        "target-uid": uid(10),
        "target-domain-uid": DOMAIN,
        "target-name": "Empty exception rulebase",
        "status": "same-domain-rulebase-candidate",
        "semantics": "revision-selected-candidate-not-installed-policy",
    }
    assert rules[uid(2)].raw_extra["backup-threat-source-fields"]["exceptions"] == uid(10)
    assert rules[uid(3)].backup_exception_rulebase_evidence["status"] == "other-domain-only"
    assert rules[uid(4)].backup_exception_rulebase_evidence["status"] == "ambiguous-in-domain"
    assert rules[uid(5)].backup_exception_rulebase_evidence["status"] == "missing-rulebase-in-selected-revisions"
    assert rules[uid(6)].backup_exception_rulebase_evidence is None
    assert rules[uid(7)].backup_exception_rulebase_evidence is None
    assert not any(r["command"] == "show-threat-rule-exception-rulebase" for r in responses)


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


def test_policy_coverage_reconciles_scoped_rules_and_shared_package_links():
    active = {
        "policypackage_data": [row(1, accesspolicycontainer=uid(3)), row(2, accesspolicycontainer=uid(3))],
        "accesspolicycontainer_data": [row(3, accesspolicy=uid(4), natpolicy=uid(5))],
        "accesspolicy_data": [row(4)],
        "natpolicy_data": [row(5, rulebase=uid(6))],
        "natrulebase_data": [row(6)],
        "accessctrlrulebase_data": [row(7)],
        "ct_policy_with_layers_layers_data": [{"domainid": DOMAIN, "owner_id": uid(4),
                                               "layers": uid(7), "layer_order": "0"}],
        "accessctrlrule_data": [row(8), row(9), row(10), row(13)],
        "natrule_data": [row(11), {"domainid": "other", "objid": uid(12)}],
        "ct_nat_rule_original_src_data": [
            {"domainid": DOMAIN, "owner_id": uid(11), "originalsrc": uid(20)},
            {"domainid": DOMAIN, "owner_id": uid(12), "originalsrc": uid(20)},
        ],
        "rulebaseentitylocalinstance_data": [
            row(30, owner=uid(7), entity=uid(8), entitytype="RULE"),
            row(31, owner=uid(7), entity=uid(99), entitytype="RULE"),
            row(32, owner=uid(7), entity=uid(9), entitytype="RULE", parenteli=uid(98)),
            row(35, owner=uid(7), entity=uid(8), entitytype="RULE"),
            row(33, owner=uid(6), entity=uid(11), entitytype="RULE"),
            row(34, owner=uid(70), entity=uid(10), entitytype="RULE"),
        ],
    }
    diagnostics = []
    responses = build_management_responses(active, diagnostics=diagnostics)
    packages = next(r for r in responses if r["command"] == "show-packages")["data"]["objects"]
    assert all(p["backup-nat-rulebase-uid"] == uid(6) for p in packages)
    scope = next(d for d in diagnostics if d["type"] == "backup-policy-scope-coverage" and d["name"] == "access")
    assert scope["package_uids"] == [uid(1), uid(2)]
    assert scope["counts"] == {"placements": 4, "placed": 2, "emitted": 1,
                                "emitted_rule_placements": 2, "placed_not_emitted": 1, "unresolved_placements": 2}
    domain = next(d for d in diagnostics if d["type"] == "backup-policy-domain-coverage" and d["name"] == "access")
    assert domain["counts"] == {"rule_identities": 4, "rule_placements": 4, "emitted_rule_placements": 2,
                                "unemitted_rule_placements": 2, "placed": 3,
                                "emitted": 1, "unplaced": 1, "placed_not_emitted": 2}
    unmatched = next(d for d in diagnostics if d["type"] == "backup-nat-unmatched-owner")
    assert unmatched["domainid"] == DOMAIN and unmatched["owner_uid"] == uid(12)
    assert unmatched["counts"] == {"original-source": 1}


def test_cpm_schema_coverage_counts_skipped_evidence_without_retaining_values():
    revision = f"{DOMAIN}\t0\t1\t10\tf"
    dump = (
        "\\connect cpm\n"
        f"COPY domainversion (domainid, currentversion) FROM stdin;\n{DOMAIN}\t5\n\\.\n"
        "COPY accessctrlrule_data (objid, domainid, dlesession, fromversion, toversion, deleted, unused_flag) FROM stdin;\n"
        f"{uid(1)}\t{revision}\tsecret-value\n\\.\n"
        "COPY dleobjectderef_data (objid, domainid, dlesession, fromversion, toversion, deleted) FROM stdin;\n\\.\n"
        "COPY dbindexunknown_data (objid, password, interface_name) FROM stdin;\n"
        "secret-value\tsecret-value\tsecret-value\n\\.\n"
        "COPY networkinterface_data (objid, domainid, dlesession, fromversion, toversion, deleted, password, interface_name) FROM stdin;\n"
        f"{uid(2)}\t{revision}\tsecret-value\tsecret-value\n\\.\n"
        "COPY abstractauditlogbase (message) FROM stdin;\nsecret-value\n\\.\n"
        "COPY password_private_key (token) FROM stdin;\nsecret-value\n\\.\n"
        "COPY unrecognized_empty (field) FROM stdin;\n\\.\n"
        'COPY public."opaque$identifier" (field) FROM stdin;\nsecret-value\nsecret-value\n\\.\n'
    ).encode()
    summary, _ = read_management_bundle(io.BytesIO(dump))
    assert "secret-value" not in str(summary)
    coverage = next(r for r in summary if r["type"] == "backup-cpm-schema-coverage")
    assert coverage["counts"]["empty_skipped_schema_blocks"] == 1
    assert coverage["counts"]["unparsed_copy_blocks"] == 1
    assert coverage["counts"]["unparsed_copy_rows"] == 2
    rows = [r for r in summary if r["type"] == "backup-cpm-skipped-schema"]
    skipped = next(r for r in rows if r["name"] == "dbindexunknown_data")
    assert skipped["classification"] == "internal-index" and skipped["table_skipped"]
    assert skipped["sensitive_column_count"] == 1 and "password" not in skipped["skipped_columns"]
    network = next(r for r in rows if r["name"] == "networkinterface_data")
    assert not network["table_skipped"]
    assert network["sensitive_column_count"] == 1 and "password" not in network["skipped_columns"]
    candidate = next(r for r in summary if r["type"] == "backup-candidate-interface-record")
    assert candidate["uid"] == uid(2)
    assert "password" not in candidate["source_fields"]
    assert "interface_name" not in candidate["source_fields"]
    assert next(r for r in rows if r["name"] == "abstractauditlogbase")["classification"] == "metadata"
    assert any(r["table_name_redacted"] for r in rows)
    unparsed = next(r for r in rows if r["name"] == "unparsed-copy-schema")
    assert unparsed["rows"] == 2 and unparsed["schema_kind"] == "quoted-identifier"
    assert "opaque$identifier" not in str(summary)
    rule = next(r for r in rows if r["name"] == "accessctrlrule_data")
    assert not rule["table_skipped"] and rule["skipped_columns"] == ["unused_flag"]


def test_source_policy_fields_are_retained_without_inferred_order_or_links():
    active = {
        "policypackage_data": [row(1, accesspolicycontainer=uid(2), comments="Package comment",
                                   usethreatpolicy="t", threatpolicy=uid(19))],
        "accesspolicycontainer_data": [row(2, accesspolicy=uid(3))],
        "accesspolicy_data": [row(3)],
        "accessctrlrulebase_data": [row(4, comments="Layer comment", dataawarenesson="f")],
        "ct_policy_with_layers_layers_data": [{"domainid": DOMAIN, "owner_id": uid(3), "layers": uid(4), "layer_order": "0"}],
        "accessctrlrule_data": [row(5, useaccounting="t", numhierarchical="1.2", vpnmode="private-value")],
        "rulebaseentitylocalinstance_data": [row(6, owner=uid(4), entity=uid(5), entitytype="RULE",
                                                policypackageid=uid(1), overrideenabled="t")],
    }
    responses = build_management_responses(active)
    package = next(r for r in responses if r["command"] == "show-packages")["data"]["objects"][0]
    layer = next(r for r in responses if r["command"] == "show-access-rulebase")["data"]
    rule = layer["rulebase"][0]
    assert package["comments"] == "Package comment" and package["backup-policy-links"] == {"threatpolicy": uid(19)}
    assert package["backup-source-fields"] == {"usethreatpolicy": "t"}
    assert layer["comments"] == "Layer comment" and layer["backup-source-fields"] == {"dataawarenesson": "f"}
    assert rule["backup-source-fields"] == {"useaccounting": "t", "numhierarchical": "1.2", "vpnmode": "[UNREPORTED]"}
    assert "private-value" not in str(responses)
    assert rule["backup-ordering"] == "unverified" and rule["backup-placement-package-uid"] == uid(1)
    assert rule["backup-placement-override-enabled"] is True


def test_captive_portal_and_frequency_survive_copy_and_rule_projection():
    rev = f"{DOMAIN}\t0\t-1\t1\t10\tf"
    columns = "domainid, dlesession, editingsession, fromversion, toversion, deleted"
    dump = (
        "COPY domainversion (domainid, currentversion) FROM stdin;\n"
        f"{DOMAIN}\t5\n\\.\n"
        f"COPY accessctrlrule_data (objid, enablecaptiveportal, frequencyunit, frequencyunittype, matchcriteria, {columns}) FROM stdin;\n"
        f"{uid(5)}\tt\t60\tminutes\tall\t{rev}\n\\.\n"
        f"COPY dleobjectderef_data (objid, {columns}) FROM stdin;\n\\.\n"
        f"COPY accessctrlrulebase_data (objid, {columns}) FROM stdin;\n{uid(4)}\t{rev}\n\\.\n"
        f"COPY rulebaseentitylocalinstance_data (objid, owner, entity, entitytype, enabled, {columns}) FROM stdin;\n"
        f"{uid(6)}\t{uid(4)}\t{uid(5)}\tRULE\tt\t{rev}\n\\.\n"
    ).encode()
    _, responses = read_management_bundle(io.BytesIO(dump))
    rule = next(r for r in responses if r["command"] == "show-access-rulebase")["data"]["rulebase"][0]
    assert rule["backup-captive-portal-enabled"] is True
    assert rule["backup-source-fields"] == {"frequencyunit": "60", "frequencyunittype": "minutes", "matchcriteria": "all"}


def test_session_description_settings_remain_scoped_candidates():
    rev = f"{DOMAIN}\t0\t1\t10\tf"
    columns = "domainid, dlesession, fromversion, toversion, deleted"
    dump = (
        "COPY domainversion (domainid, currentversion) FROM stdin;\n"
        f"{DOMAIN}\t5\n\\.\n"
        f"COPY accessctrlrule_data (objid, {columns}) FROM stdin;\n\\.\n"
        f"COPY dleobjectderef_data (objid, {columns}) FROM stdin;\n\\.\n"
        f"COPY enforcesessiondescriptionsettings_data (objid, enforcesessiondescription, performenforcementonlogon, performenforcementonpublish, workingsessionmode, sessionnameanddesctemplate, {columns}) FROM stdin;\n"
        f"{uid(7)}\tt\tf\tt\tmandatory\tprivate text\t{rev}\n\\.\n"
    ).encode()
    summary, _ = read_management_bundle(io.BytesIO(dump))
    record = next(r for r in summary if r.get("source_table") == "enforcesessiondescriptionsettings_data")
    assert record["domainid"] == DOMAIN
    assert record["source_fields"] == {"enforcesessiondescription": "t", "performenforcementonlogon": "f",
                                       "performenforcementonpublish": "t", "workingsessionmode": "mandatory"}
    assert "private text" not in str(summary)


def test_idle_logout_settings_retain_explicit_threshold_and_flag():
    revision = f"{DOMAIN}\t0\t1\t10\tf"
    columns = "domainid, dlesession, fromversion, toversion, deleted"
    dump = (
        "COPY domainversion (domainid, currentversion) FROM stdin;\n"
        f"{DOMAIN}\t5\n\\.\n"
        f"COPY accessctrlrule_data (objid, {columns}) FROM stdin;\n\\.\n"
        f"COPY dleobjectderef_data (objid, {columns}) FROM stdin;\n\\.\n"
        f"COPY idlelogoutsettings_data (objid, idletimeoutthreshold, restartonidletimeout, {columns}) FROM stdin;\n"
        f"{uid(8)}\t30\tt\t{revision}\n\\.\n"
    ).encode()
    summary, _ = read_management_bundle(io.BytesIO(dump))
    record = next(r for r in summary if r.get("source_table") == "idlelogoutsettings_data")
    assert record["domainid"] == DOMAIN
    assert record["source_fields"] == {"idletimeoutthreshold": "30", "restartonidletimeout": "t"}


def test_unplaced_access_and_nat_rules_retain_scoped_selectors_without_invented_placement():
    active = {
        "dleobjectderef_data": [row(1, name="Host", cpmitype="host", cpmitable="network_objects")],
        "accessctrlrule_data": [row(2, name="Unplaced access", srcs=[uid(1)], dsts=[uid(99)],
                                    src_negated="t", comments="private text")],
        "natrule_data": [row(3, name="Unplaced NAT", natmethod="static")],
        "ct_nat_rule_original_src_data": [{"domainid": DOMAIN, "owner_id": uid(3), "originalsrc": uid(1)}],
        "rulebaseentitylocalinstance_data": [
            row(4, owner=uid(5), entity=uid(3), entitytype="RULE", position_=".A", enabled="f"),
        ],
    }
    diagnostics = []
    responses = build_management_responses(active, diagnostics=diagnostics)
    candidates = {r["uid"]: r for r in diagnostics if r["type"] == "backup-unemitted-policy-rule"}
    assert candidates[uid(2)]["reason"] == "no-identified-rule-placement"
    assert candidates[uid(2)]["reference_candidates"]["srcs"][0]["name"] == "Host"
    assert candidates[uid(2)]["reference_candidates"]["dsts"][0]["type"] == "unknown"
    assert candidates[uid(3)]["reason"] == "placement-not-emitted"
    assert candidates[uid(3)]["reference_candidates"]["original-source"][0]["uid"] == uid(1)
    assert candidates[uid(3)]["placement_candidates"][0]["enabled"] is False
    assert not any(r["command"] in ("show-access-rulebase", "show-nat-rulebase") for r in responses)
    assert "private text" not in str(candidates)


def test_cpm_schema_limits_do_not_spend_budget_on_empty_blocks():
    required = (
        "COPY domainversion (domainid, currentversion) FROM stdin;\n\\.\n"
        "COPY accessctrlrule_data (domainid, dlesession, fromversion, toversion, deleted) FROM stdin;\n\\.\n"
        "COPY dleobjectderef_data (domainid, dlesession, fromversion, toversion, deleted) FROM stdin;\n\\.\n"
    )
    columns = ", ".join(f"field{i}" for i in range(20))
    empty = "".join(f"COPY empty{i} ({columns}) FROM stdin;\n\\.\n" for i in range(MAX_SCHEMA_TABLE_BLOCKS + 1))
    full = "".join(f"COPY table{i} ({columns}) FROM stdin;\nvalue\n\\.\n" for i in range(MAX_SCHEMA_TABLE_BLOCKS + 1))
    coverage = {}
    _scan(io.BytesIO((required + empty + full).encode()), coverage=coverage)
    assert len(coverage["tables"]) == MAX_SCHEMA_TABLE_BLOCKS
    assert coverage["omitted_table_blocks"] == 1 and coverage["omitted_rows"] == 1
    assert coverage["column_names_retained"] == MAX_SCHEMA_COLUMN_NAMES_TOTAL
    assert coverage["skipped_table_blocks"] == MAX_SCHEMA_TABLE_BLOCKS + 1


def test_section_children_are_extracted_without_duplicate_rulebase_payload():
    from fwmigrate.vendors.checkpoint.extraction.policy import extract_access_rulebase

    response = CheckPointResponse(command="show-access-rulebase", data={
        "uid": uid(1), "rulebase": [
            {"uid": uid(2), "name": "Parent", "type": "access-section",
             "backup-position": ".1", "rulebase": [
                 {"uid": uid(3), "name": "Child", "type": "access-rule", "enabled": True},
             ]},
        ],
    })
    records = extract_access_rulebase(response)
    section = next(item for kind, item in records if kind == "access_sections")
    rule = next(item for kind, item in records if kind == "access_rules")
    assert section.uid == uid(2)
    assert section.raw_extra["backup-position"] == ".1"
    assert "rulebase" not in section.raw_extra
    assert rule.uid == uid(3)
    assert rule.enabled is True
    assert len(response.data["rulebase"][0]["rulebase"]) == 1
