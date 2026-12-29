from fwmigrate.vendors.cisco_ftd.derived import build_ftd_derived_views
from fwmigrate.vendors.cisco_ftd.fmc.backup.application_catalog import project_application_catalog
from fwmigrate.vendors.cisco_ftd.fmc.backup.mapper import map_deployment
from fwmigrate.vendors.cisco_ftd.model import CiscoFTDApplication, CiscoFTDReference
from fwmigrate.vendors.cisco_ftd.relationships.references import FTDReferenceKind, FTDReferenceResolver
from types import SimpleNamespace

POLICY = "11111111-1111-4111-8111-111111111111"
RULE = "22222222-2222-4222-8222-222222222222"
DOMAIN = "33333333-3333-4333-8333-333333333333"


def test_catalog_matches_only_unique_explicit_application_ids():
    config = map_deployment([
        ("policies", POLICY, "FirewallPolicy", {"name": "Policy", "ruleSets": [{"rules": [RULE]}]}),
        ("objects", RULE, "FirewallRule", {"name": "Rule", "domainUuid": DOMAIN, "apps": [
            {"type": "app", "value": "10"}, {"type": "app", "value": "20"},
            {"type": "app", "value": "30"}, {"type": "filter", "value": "10"}]}),
    ], "1", "2")
    project_application_catalog(config, [
        "10\tExample App\t1\t2\t3\n20\tFirst\t1\t2\t3\n20\tSecond\t1\t2\t3\n",
        "category\t1\n", "appid\tname\t1\n",
    ])
    refs = config.access_control_policies[0].rules[0].applications
    assert refs[0].source_id == "10" and refs[0].name == "Example App"
    assert refs[1].source_attributes["application_catalog_status"] == "AMBIGUOUS"
    assert refs[2].source_attributes["application_catalog_status"] == "NOT_OBSERVED"
    assert [app.source_id for app in config.applications] == ["10"]
    derived = build_ftd_derived_views(config)
    assert any(row["target_id"] == "10" and row["kind"] == "APPLICATION"
               for row in derived.resolved_references)


def test_catalog_incomplete_and_revision_scope_do_not_resolve():
    config = map_deployment([
        ("objects", RULE, "FirewallRule", {"name": "Rule", "apps": [{"type": "app", "value": "10"}]}),
    ], "1", "2")
    project_application_catalog(config, ["10\tExample\t1\t2\t3", None])
    assert not config.applications
    resolver = FTDReferenceResolver()
    resolver.register(FTDReferenceKind.APPLICATION, [CiscoFTDApplication(
        source_id="10", name="Example", source_plane="fmc-backup", source_context="archive:1/revision:2",
        source_attributes={"catalog_scope": "REVISION"})])
    owner = SimpleNamespace(source_plane="fmc-backup", source_context="archive:1/revision:3",
                            domain_id=DOMAIN, device_id=None, name="Rule", source_id=RULE)
    resolver.resolve(owner, "applications", CiscoFTDReference(source_id="10"), (FTDReferenceKind.APPLICATION,))
    assert not resolver.resolved
    owner.source_context = "archive:1/revision:2"
    resolver.resolve(owner, "applications", CiscoFTDReference(source_id="10"), (FTDReferenceKind.APPLICATION,))
    assert len(resolver.resolved) == 1
    resolver.register(FTDReferenceKind.APPLICATION, [CiscoFTDApplication(
        source_id="20", name="Unscoped", source_plane="fmc-backup", source_context=owner.source_context)])
    resolver.resolve(owner, "applications", CiscoFTDReference(source_id="20"), (FTDReferenceKind.APPLICATION,))
    assert len(resolver.resolved) == 1
