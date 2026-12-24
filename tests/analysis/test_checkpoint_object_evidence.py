from fwmigrate.analysis.objects.usage_index import UsageIndex
from fwmigrate.analysis.objects.workspace import AddressWorkspace
from fwmigrate.vendors.checkpoint.model.address import CPHost, CPNetwork, CPGroup
from fwmigrate.vendors.checkpoint.model.policy import CPAccessRule
from fwmigrate.vendors.checkpoint.model.source import CheckPointConfig
from fwmigrate.vendors.checkpoint.object_evidence import address_rows, reference_edges
from fwmigrate.vendors.checkpoint.relationships.references import build_reference_index, build_memberships


def test_checkpoint_object_workspace_scoped_indirect_references():
    cfg = CheckPointConfig(
        hosts=[CPHost(uid="h1", name="Host", domain_uid="a", ipv4_address="192.0.2.1"),
               CPHost(uid="h2", name="Host", domain_uid="b", ipv4_address="192.0.2.1")],
        networks=[CPNetwork(uid="n", name="Network", domain_uid="a", subnet4="192.0.2.0", mask_length4=24)],
        groups=[CPGroup(uid="g", name="Group", domain_uid="a", members=["h1"])],
        access_rules=[CPAccessRule(uid="r", name="Rule", domain_uid="a", source=["g"])],
    )
    index = build_reference_index(cfg)
    index.memberships = build_memberships(cfg, index)
    rows = list(address_rows(cfg))
    workspace = AddressWorkspace(rows, UsageIndex(reference_edges(cfg, index), False))
    first, second = [workspace.public(row["object_id"]) for row in rows[:2]]
    assert first["direct_count"] == 1
    assert first["indirect_count"] == 1
    assert second["usage_status"] == "unverified"
    assert rows[2]["normalized_value"] == "192.0.2.0/24"
    assert workspace.query("overlaps", {"scope": "a", "filter": "contains"}, 0, 50)["total"] > 0
