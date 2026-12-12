from fwmigrate.vendors.juniper_srx.resolver import JuniperReferenceResolver
from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source


def test_zone_address_book_precedes_global_and_nat_is_global_only():
    source = """set security zones security-zone trust
set security address-book global address duplicate 198.51.100.1/32
set security address-book tenant-book address duplicate 192.0.2.1/32
set security address-book tenant-book attach zone trust
"""
    analysis = extract_juniper_source(source)
    resolver = JuniperReferenceResolver(analysis.config.get_context())

    policy_result = resolver.resolve_policy_source("trust", "duplicate")
    nat_result = resolver.resolve_nat("duplicate")

    assert policy_result.address_book == "tenant-book"
    assert policy_result.address.prefix == "192.0.2.1/32"
    assert nat_result.address_book == "global"
    assert nat_result.address.prefix == "198.51.100.1/32"


def test_nested_set_cycles_collisions_reserved_names_and_missing_members_are_reported():
    source = """set security address-book global address server 192.0.2.10/32
set security address-book global address-set set-a address-set set-b
set security address-book global address-set set-a address-set missing-set
set security address-book global address-set set-b address-set set-a
set security address-book global address-set server address server
set security address-book global address any 0.0.0.0/0
"""
    analysis = extract_juniper_source(source)
    resolver = JuniperReferenceResolver(analysis.config.get_context())
    book = analysis.config.get_context().address_books["global"]
    _, has_cycle = resolver.expand_address_set(book, "set-a")
    issues = {issue.code for issue in analysis.validation.issues}

    assert has_cycle is True
    assert "ADDRESS_SET_CYCLE" in issues
    assert "ADDRESS_BOOK_NAME_COLLISION" in issues
    assert "RESERVED_ADDRESS_NAME" in issues
    missing = [item for item in analysis.derived.dependencies
               if item.expected_type == "address-set" and item.reference == "missing-set"]
    assert len(missing) == 1
    assert missing[0].result == "UNRESOLVED"
    assert any(issue.code == "UNRESOLVED_REFERENCE" and issue.reference == "missing-set"
               for issue in analysis.validation.issues)


def test_legacy_zone_local_book_is_typed_but_not_used_without_release_evidence():
    source = """set security zones security-zone trust
set security zones security-zone trust address-book address legacy-web 192.0.2.44/32
set security policies from-zone trust to-zone untrust policy legacy-policy match source-address legacy-web
"""
    analysis = extract_juniper_source(source)
    context = analysis.config.get_context()
    book = context.address_books["zone-local:trust"]
    resolver = JuniperReferenceResolver(context)

    assert book.addresses["legacy-web"].prefix == "192.0.2.44/32"
    assert book.addresses["legacy-web"].zone == "trust"
    assert book.source_attributes["release_compatibility"] == "unverified; preserved for review"
    legacy_command = next(command for item in analysis.inventory_items for command in item.commands
                          if "address-book address legacy-web" in " ".join(command.values))
    assert legacy_command.status.value == "SOURCE_ONLY"
    assert legacy_command.requires_manual_review is True
    assert resolver.resolve_policy_source("trust", "legacy-web").is_unresolved
