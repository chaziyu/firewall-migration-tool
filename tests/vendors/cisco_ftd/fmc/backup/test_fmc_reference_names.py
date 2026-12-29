from uuid import UUID

from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.web_report.shared import ref, reference_names
from fwmigrate.vendors.cisco_ftd.model import CiscoFTDReference
from fwmigrate.vendors.cisco_ftd.reference_reporting import policy_default_references, policy_parent_names
from fwmigrate.vendors.cisco_ftd.web_report.backup_evidence import _backup_detail_rows


def _id(n):
    return str(UUID(f"12345678-1234-4123-8123-{n:012d}"))


def test_display_names_require_unique_scoped_resolution():
    domain, other, target, group = map(_id, range(4))
    rows = [
        ("objects", target, "NetworkObject", {"name": "Host", "domainUuid": other,
                                              "isGroup": False, "ip": ["192.0.2.1"]}),
        ("objects", group, "NetworkObject", {"name": "Group", "domainUuid": domain,
                                             "isGroup": True, "refUuids": [target]}),
    ]
    config = map_deployment(rows, "1", "2")
    derived = build_ftd_derived_views(config)
    assert derived.unresolved_references[0].status == "OUT_OF_SCOPE"
    names = reference_names(config, derived=derived)
    assert ref(CiscoFTDReference(source_id=target), name_by_id=names) == target

    rows[0][3]["domainUuid"] = domain
    config = map_deployment(rows, "1", "2")
    derived = build_ftd_derived_views(config)
    names = reference_names(config, derived=derived)
    assert ref(CiscoFTDReference(source_id=target), name_by_id=names) == "Host"
    assert reference_names(config) == {}


def test_policy_parent_ids_resolve_once_in_the_same_scope():
    acp, child, ips, ips_child, nap, nap_child = map(_id, range(6))
    config = map_deployment([
        ("policies", acp, "FirewallPolicy", {"name": "ACP"}),
        ("policies", child, "FirewallPolicy", {"name": "Child ACP", "basePolicy": acp}),
        ("policies", ips, "IntrusionPolicy", {"name": "IPS"}),
        ("policies", ips_child, "IntrusionPolicy", {"name": "Child IPS", "basePolicy": ips}),
        ("policies", nap, "Snort3NetworkAnalysisPolicy", {"name": "NAP"}),
        ("policies", nap_child, "Snort3NetworkAnalysisPolicy", {"name": "Child NAP", "basePolicy": nap}),
    ], "1", "2")
    derived = build_ftd_derived_views(config)
    parents = [edge for edge in derived.resolved_references if edge["field"] == "base_policy"]
    assert {(edge["owner_id"], edge["target_name"]) for edge in parents} == {
        (child, "ACP"), (ips_child, "IPS"), (nap_child, "NAP")}
    assert len(parents) == 3
    assert set(policy_parent_names(derived).values()) == {"ACP", "IPS", "NAP"}
    rows = _backup_detail_rows(config, "intrusion_policies", derived)
    assert next(row for row in rows if row["source_id"] == ips_child)["base_policy"] == "IPS"
    rows = _backup_detail_rows(config, "network_analysis_policies", derived)
    assert next(row for row in rows if row["source_id"] == nap_child)["base_policy"] == "NAP"


def test_native_policy_fields_and_checksum_coverage_are_evidence_based():
    parent, child, nap, alert, list_id = map(_id, range(10, 15))
    config = map_deployment([
        ("policies", parent, "Snort3IntrusionPolicy", {"name": "Parent"}),
        ("policies", child, "Snort3IntrusionPolicy", {"name": "Child", "basePolicy": parent, "mode": 2}),
        ("policies", nap, "Snort3NetworkAnalysisPolicy", {"name": "NAP", "basePolicy": "native-token", "mode": 1}),
        ("objects", alert, "AlertConfig", {"name": "Alert", "type": "syslog", "inuse": 1}),
        ("objects", list_id, "IPListObject", {"name": "List", "ipStr": "192.0.2.1", "md5Sum": "a" * 32}),
    ], "1", "2")
    statuses = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert statuses["Snort3IntrusionPolicy.mode"] == "Partial"
    assert statuses["Snort3IntrusionPolicy.basePolicy"] == "Partial"
    assert statuses["Snort3NetworkAnalysisPolicy.mode"] == "Partial"
    assert statuses["AlertConfig.inuse"] == "Partial"
    assert statuses["IPListObject.md5Sum"] == "Partial"
    assert "a" * 32 not in repr(config)


def test_self_parent_is_not_reported_as_a_resolved_parent():
    uid = _id(22)
    config = map_deployment([("policies", uid, "FirewallPolicy", {"name": "Policy", "basePolicy": uid})], "1", "2")
    derived = build_ftd_derived_views(config)
    assert not policy_parent_names(derived)
    assert any(issue.reason == "self-reference" for issue in derived.unresolved_references)


def test_duplicate_owner_with_unresolved_parent_cannot_supply_a_display_name():
    parent, child, missing = map(_id, range(30, 33))
    config = map_deployment([
        ("policies", parent, "IntrusionPolicy", {"name": "Parent"}),
        ("policies", child, "IntrusionPolicy", {"name": "Child", "basePolicy": parent}),
        ("policies", child, "IntrusionPolicy", {"name": "Duplicate", "basePolicy": missing}),
    ], "1", "2")
    assert not policy_parent_names(build_ftd_derived_views(config))


def test_numeric_reputation_id_is_separate_from_the_source_uuid():
    uid = _id(40)
    config = map_deployment([("objects", uid, "URLReputation", {"name": "Reputation", "id": "123"})], "1", "2")
    item = config.native_resources[0]
    assert item.source_id == uid
    assert item.raw_extra["native_id"] == "123"
    statuses = {row["name"]: row["status"] for row in config.source_metadata["field_accounting"]}
    assert statuses["URLReputation.id"] == "Partial"


def test_advanced_inspection_defaults_resolve_separately_from_rule_defaults():
    acp, ips, variables, other = map(_id, range(50, 54))
    config = map_deployment([
        ("policies", acp, "FirewallPolicy", {"name": "ACP", "advanced": {
            "intrusionDefaults": {"ipsPolicy": ips, "varset": variables}}}),
        ("policies", ips, "Snort3IntrusionPolicy", {"name": "IPS"}),
        ("objects", variables, "VariableSet", {"name": "Variables"}),
        ("policies", other, "FirewallPolicy", {"name": "Other", "advanced": {
            "intrusionDefaults": {"ipsPolicy": variables}}}),
    ], "1", "2")
    derived = build_ftd_derived_views(config)
    rows = policy_default_references(derived)
    refs = rows[(config.access_control_policies[0].source_context, None, None, acp)]
    assert {(r["field"], r["target_name"], r["status"]) for r in refs} == {
        ("advanced.intrusionDefaults.ipsPolicy", "IPS", "RESOLVED"),
        ("advanced.intrusionDefaults.varset", "Variables", "RESOLVED"),
    }
    other_refs = rows[(config.access_control_policies[1].source_context, None, None, other)]
    assert other_refs[0]["status"] == "WRONG_KIND"
    preview = _backup_detail_rows(config, "access_control_policies", derived)
    assert preview[0]["details"]["advanced_inspection_references"] == refs
