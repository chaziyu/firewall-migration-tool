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
