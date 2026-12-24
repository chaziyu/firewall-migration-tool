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


def test_legacy_zone_local_book_is_typed_and_retained_as_unverified_candidate():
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
    result = resolver.resolve_policy_source("trust", "legacy-web")
    assert result.is_unresolved is True
    assert result.resolution_status == "UNVERIFIED"
    assert result.candidate_target_paths == [
        "security zones security-zone trust address-book address legacy-web"
    ]
    dependency = next(item for item in analysis.derived.dependencies
                      if item.source_object == "legacy-policy" and item.source_field == "source-address")
    assert dependency.result == "UNVERIFIED"
    assert dependency.candidate_target_paths == result.candidate_target_paths
    assert any(issue.code == "LEGACY_ADDRESS_BOOK_COMPATIBILITY" and issue.reference == "legacy-web"
               for issue in analysis.validation.issues)


def test_legacy_and_modern_same_name_is_ambiguous_and_never_falls_back():
    source = """set security zones security-zone trust
set security zones security-zone trust address-book address duplicate 198.51.100.10/32
set security address-book modern-book attach zone trust
set security address-book modern-book address duplicate 192.0.2.10/32
set security policies from-zone trust to-zone untrust policy p match source-address duplicate
"""
    analysis = extract_juniper_source(source)
    result = JuniperReferenceResolver(analysis.config.get_context()).resolve_policy_source("trust", "duplicate")

    assert result.resolution_status == "AMBIGUOUS"
    assert result.is_unresolved is True
    assert result.candidate_target_paths == [
        "security zones security-zone trust address-book address duplicate",
        "security address-book modern-book address duplicate",
    ]
    issue = next(item for item in analysis.validation.issues if item.code == "AMBIGUOUS_REFERENCE")
    assert issue.reference == "duplicate"


def test_multiple_modern_books_attached_to_one_zone_are_not_last_write_wins():
    source = """set security zones security-zone trust
set security address-book book-a attach zone trust
set security address-book book-a address duplicate 192.0.2.1/32
set security address-book book-b attach zone trust
set security address-book book-b address duplicate 192.0.2.2/32
set security address-book global address duplicate 198.51.100.1/32
"""
    analysis = extract_juniper_source(source)
    result = JuniperReferenceResolver(analysis.config.get_context()).resolve_policy_source("trust", "duplicate")

    assert result.resolution_status == "AMBIGUOUS"
    assert result.is_unresolved is True
    assert len(result.candidate_target_paths) == 2
    assert any(issue.code == "MULTIPLE_ADDRESS_BOOK_ATTACHMENTS" for issue in analysis.validation.issues)


def test_catalog_resolves_only_exact_verified_policy_application_identities():
    from fwmigrate.vendors.juniper_srx.builtin_applications import PREDEFINED_IDP_SERVICE_IDENTITIES

    resolver = JuniperReferenceResolver(extract_juniper_source("").config.get_context())
    for name in ("junos-ms-sql", "junos-netbios-session", "junos-smb-session", "junos-sqlnet-v2",
                 "junos-mail", "junos-dhcp-client"):
        assert resolver.resolve_application(name) == (True, False, name)
    assert resolver.resolve_application("JUNOS-MS-SQL")[2] is None
    assert resolver.resolve_application("junos-rdp")[2] is None
    assert resolver.resolve_application("junos-tcp-any")[2] is None
    assert "junos-tcp-any" in PREDEFINED_IDP_SERVICE_IDENTITIES

from fwmigrate.vendors.juniper_srx.application_catalog import ingest_junos_defaults_catalog


_HIERARCHICAL = """\
groups {
    junos-defaults {
        applications {
            application junos-ftp {
                application-protocol ftp;
                protocol tcp;
                destination-port 21;
            }
            application junos-tftp {
                application-protocol tftp;
                protocol udp;
                destination-port 69;
            }
        }
    }
}
"""

_DISPLAY_SET = """\
set groups junos-defaults applications application junos-ftp application-protocol ftp
set groups junos-defaults applications application junos-ftp protocol tcp
set groups junos-defaults applications application junos-ftp destination-port 21
set groups junos-defaults applications application junos-tftp application-protocol tftp
set groups junos-defaults applications application junos-tftp protocol udp
set groups junos-defaults applications application junos-tftp destination-port 69
"""


def test_hierarchical_and_display_set_catalogs_have_same_typed_definitions():
    hierarchical = ingest_junos_defaults_catalog(
        _HIERARCHICAL, source_version="24.2R1", platform="SRX", source_complete=True
    )
    display_set = ingest_junos_defaults_catalog(
        _DISPLAY_SET, source_version="24.2R1", platform="SRX", source_complete=True
    )

    assert hierarchical.completeness == display_set.completeness == "complete"
    assert hierarchical.source_version == display_set.source_version == "24.2R1"
    assert hierarchical.platform == display_set.platform == "SRX"
    assert hierarchical.source_sha256 != display_set.source_sha256
    assert hierarchical.source_format == "junos_hierarchical"
    assert display_set.source_format == "junos_display_set"
    assert [item.model_dump(exclude={"field_candidate_history", "field_provenance"})
            for item in hierarchical.applications] == [
        item.model_dump(exclude={"field_candidate_history", "field_provenance"})
        for item in display_set.applications
    ]
    assert hierarchical.get_application("junos-ftp").top_level.destination_ports == ["21"]
    assert hierarchical.get_application("JUNOS-FTP") is None


def test_catalog_completeness_requires_explicit_provider_assertion():
    catalog = ingest_junos_defaults_catalog(_DISPLAY_SET, source_label="show groups junos-defaults")

    assert catalog.completeness == "unknown"
    assert any("not asserted" in item for item in catalog.completeness_reasons)
    assert catalog.source_label == "show groups junos-defaults"
    assert catalog.source_sha256


def test_scoped_application_export_without_group_wrapper_requires_scope_assertion():
    scoped = """\
application junos-ftp {
    protocol tcp;
    destination-port 21;
}
"""
    unasserted = ingest_junos_defaults_catalog(scoped, source_complete=True)
    asserted = ingest_junos_defaults_catalog(
        scoped, source_scope="junos-defaults-applications", source_complete=True
    )

    assert unasserted.applications == ()
    assert asserted.get_application("junos-ftp").top_level.destination_ports == ["21"]


def test_catalog_rejects_out_of_scope_applications_and_records_empty_partial_result():
    catalog = ingest_junos_defaults_catalog(
        "set applications application customer-app protocol tcp\n", source_complete=True
    )

    assert catalog.applications == ()
    assert catalog.completeness == "partial"
    assert any("No Junos-defaults" in item for item in catalog.completeness_reasons)


def test_catalog_preserves_incomplete_provider_and_parser_evidence():
    catalog = ingest_junos_defaults_catalog(
        _DISPLAY_SET,
        source_version="unknown-release",
        platform="unknown-platform",
        source_complete=False,
    )

    assert catalog.completeness == "partial"
    assert catalog.source_version == "unknown-release"
    assert catalog.platform == "unknown-platform"
    assert any("marked the catalog export incomplete" in item for item in catalog.completeness_reasons)


def test_bracketed_applications_respect_inactive_policy():
    source = """set security policies from-zone a to-zone b policy p match application [ junos-rdp junos-tcp-any ]
deactivate security policies from-zone a to-zone b policy p
"""
    analysis = extract_juniper_source(source)
    statuses = {edge.reference: edge.result for edge in analysis.derived.dependencies}
    assert statuses["junos-rdp"] == statuses["junos-tcp-any"] == "INACTIVE_SOURCE"


def test_legacy_reference_report_preserves_effective_gate():
    from fwmigrate.vendors.juniper_srx.web_report import build_juniper_preview

    source = """set security zones security-zone trust
set security zones security-zone untrust
set security zones security-zone trust address-book address legacy-web 192.0.2.44/32
set security policies from-zone trust to-zone untrust policy p match source-address legacy-web
set security policies from-zone trust to-zone untrust policy p match destination-address missing-web
set security policies from-zone trust to-zone untrust policy p match application [ junos-mail junos-dhcp-client junos-rdp junos-tcp-any ]
"""
    analysis = extract_juniper_source(source)
    sections = build_juniper_preview(analysis, defer_details=True)["sections"]
    row = sections["juniper_reference_compatibility"][0]
    assert row["scope"] == "root"
    assert row["source_resolution"] == "RESOLVED_IN_SOURCE"
    assert row["version_compatibility"] == "UNKNOWN"
    assert row["resolution_status"] == "UNVERIFIED"
    assert row["resolved_target"] == "security zones security-zone trust address-book address legacy-web"
    refs = {row["reference"]: row for row in sections["unresolved_references"]}
    assert "legacy-web" not in refs
    assert "junos-mail" not in refs
    assert "junos-dhcp-client" not in refs
    assert refs["missing-web"]["resolution_status"] == "UNRESOLVED"
    assert refs["junos-rdp"]["resolution_status"] == "UNVERIFIED"
    assert refs["junos-tcp-any"]["severity"] == "warning"
    versioned = extract_juniper_source("set version 21.4R3\n" + source)
    issue = next(item for item in versioned.validation.issues if item.code == "LEGACY_ADDRESS_BOOK_COMPATIBILITY")
    assert issue.version_compatibility == "UNSUPPORTED"


def test_explicit_application_definition_before_unknown_catalog_fallback():
    analysis = extract_juniper_source("set applications application junos-rdp protocol tcp\n")
    resolver = JuniperReferenceResolver(analysis.config.get_context())
    assert resolver.resolve_application("junos-rdp") == (True, False, "junos-rdp")
