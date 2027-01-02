from pathlib import Path

from tests.support.palo_alto_semantics import build_semantic_test_view
from fwmigrate.vendors.palo_alto.source_builder import build_panos_config
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
from fwmigrate.vendors.palo_alto.model.common.source_identity import PANSourceRecord
from fwmigrate.vendors.palo_alto.source_report import PaloAltoSourceReporter
from fwmigrate.vendors.palo_alto.validation import validate_panos_config


FIXTURES = Path(__file__).parents[2] / "fixtures"
STANDALONE = FIXTURES / "example_palo_alto.xml"
PANORAMA = FIXTURES / "palo_alto" / "integrated_panorama.xml"


def _records(path: Path):
    return {record.name: record for record in build_panos_config(path.read_text()).source_inventory}


def test_standalone_vsys_and_local_rulebase_keep_device_context():
    records = _records(STANDALONE)

    server = records["Server_Web"]
    rule = records["Allow_LAN_To_Web"]
    assert server.scope.kind == "vsys"
    assert server.scope.name == "vsys1"
    assert server.scope.device_name == "localhost.localdomain"
    assert rule.rulebase_position == "local"


def test_shared_and_device_group_scopes_are_explicit_and_not_inherited():
    records = _records(PANORAMA)

    assert records["shared-net"].scope.kind == "shared"
    assert records["shared-net"].scope.name == "shared"
    assert records["shared-pre"].rulebase_position == "pre"
    assert records["shared-post"].rulebase_position == "post"

    assert records["parent-pre"].scope.device_group == "parent"
    assert records["parent-pre"].scope.parent_device_group is None
    assert records["child-pre"].scope.device_group == "child"
    assert records["child-pre"].scope.parent_device_group == "parent"
    assert records["child-post"].rulebase_position == "post"
    assert records["vsys1"].scope.device_serial == "serial-child"
    assert records["vsys1"].scope.device_group == "child"

    child_names = {
        name for name, record in records.items() if record.scope.device_group == "child"
    }
    assert "child-pre" in child_names
    assert "child-post" in child_names
    assert "parent-pre" not in child_names
    assert "shared-net" not in child_names


def test_sibling_devices_do_not_leak_vsys_context_or_scope_identity():
    config = build_panos_config(
        """<config><devices>
          <entry name="fw-a"><vsys><entry name="vsys1"><address><entry name="a"/></address></entry></vsys></entry>
          <entry name="fw-b"><vsys><entry name="vsys1"><address><entry name="b"/></address></entry></vsys></entry>
        </devices></config>"""
    )
    records = {record.name: record for record in config.source_inventory}

    assert records["a"].scope.device_name == "fw-a"
    assert records["b"].scope.device_name == "fw-b"
    identities = {
        pan_scope_identity(record.scope)
        for record in records.values()
        if record.scope.kind == "vsys"
    }
    assert len(identities) == 2


def test_scope_identity_prefers_serial_without_encoding_parent_hierarchy():
    scope = PANSourceScope(
        kind="vsys",
        name="vsys1",
        device_name="panorama",
        device_serial="serial-child",
        device_group="child",
        parent_device_group="parent",
    )

    assert pan_scope_identity(scope) == "vsys:vsys1:device:serial-child"


def test_device_group_parent_metadata_is_independent_of_child_order():
    padding = "x" * 20_000
    config = build_panos_config(f"""<config><devices><entry name="panorama">
      <device-group><entry name="child">
        <devices><entry name="serial-child"><vsys><entry name="vsys1"/></vsys></entry></devices>
        <description>{padding}</description><parent-dg>parent</parent-dg>
      </entry></device-group>
    </entry></devices></config>""")
    records = {record.name: record for record in config.source_inventory}

    assert records["serial-child"].scope.parent_device_group == "parent"
    assert records["vsys1"].scope.parent_device_group == "parent"


def test_failed_typed_extraction_preserves_inventory_and_later_objects():
    config = build_panos_config("""<config><shared><network><sdwan>
      <traffic-distribution-profile>
        <entry name='malformed'><link><entry><weight><member>not-a-scalar</member></weight></entry></link></entry>
        <entry name='valid'><distribution-mode>weighted</distribution-mode></entry>
      </traffic-distribution-profile>
    </sdwan><address><entry name='later-address'><ip-netmask>192.0.2.1</ip-netmask><future-leaf>retain-me</future-leaf></entry></address></network></shared></config>""")

    records = {item.name: item for item in config.source_inventory}
    assert {"malformed", "valid", "later-address"} <= records.keys()
    assert records["malformed"].source_path.endswith("traffic-distribution-profile/entry")
    assert records["malformed"].scope == config.network.sdwan_traffic_distribution_profiles[0].scope
    assert records["malformed"].source_order is not None
    assert records["malformed"].source_order < records["valid"].source_order < records["later-address"].source_order
    assert config.unknown_paths and any("traffic-distribution-profile/entry" in path for path in config.unknown_paths)
    assert [item.name for item in config.network.sdwan_traffic_distribution_profiles] == ["valid"]
    assert [item.name for item in config.objects.addresses] == ["later-address"]
    assert config.objects.addresses[0].raw_extra["future-leaf"] == "retain-me"

    issue = next(item for item in config.extraction_issues if item.source_name == "malformed")
    assert (issue.domain, issue.exception_type, issue.scope) == (
        "sdwan_traffic_distribution_profile", "ValidationError", records["malformed"].scope
    )
    assert issue.source_path == records["malformed"].source_path
    assert issue.source_order == records["malformed"].source_order
    assert "not-a-scalar" in issue.message
    semantic = build_semantic_test_view(config)
    validation = validate_panos_config(config, semantic.relationships, semantic.transformations)
    assert any(item.severity == "warning" and item.domain == "extraction" and item.source_name == "malformed" for item in validation.issues)


def test_unsupported_source_remains_in_inventory():
    config = build_panos_config("<config><shared><future-domain><entry name='unknown'><future-leaf>keep</future-leaf></entry></future-domain></shared></config>")
    record = next(item for item in config.source_inventory if item.name == "unknown")
    assert record.source_path.endswith("future-domain/entry")
    assert record.values["future-leaf"] == "keep"


def test_unsupported_non_entry_branch_is_preserved_and_sanitized():
    config = build_panos_config("""<config><shared><future-settings>
      <mode>custom</mode><api-key>do-not-export</api-key>
    </future-settings></shared></config>""")

    record = next(item for item in config.source_inventory if item.kind == "future-settings")
    assert record.source_path.endswith("shared/future-settings")
    assert record.scope.kind == "shared"
    assert record.values["mode"] == "custom"
    assert "do-not-export" not in record.raw_xml
    assert "[REDACTED]" in record.raw_xml


def test_analysis_and_preview_retain_sanitized_elements_without_serializing_records():
    reporter = PaloAltoSourceReporter()
    analysis = reporter.analyze_source("<config><shared><future><entry name='x'><api-key>secret</api-key><empty/></entry></future></shared></config>")
    record = next(item for item in analysis.config.source_inventory if item.name == "x")

    assert record._appendix_element is not None
    assert record._legacy_raw_xml is None
    preview = reporter.build_preview(analysis)
    assert "secret" not in str(preview)
    assert record._legacy_raw_xml is None

    dumped = record.model_dump()
    assert dumped["raw_xml"] == record.raw_xml
    assert "_source_element" not in dumped
    assert "secret" not in str(dumped)
    assert "[REDACTED]" in dumped["raw_xml"]

    legacy = PANSourceRecord(kind="entry", source_path="x/entry", raw_xml="<entry name='legacy'/>")
    assert legacy.raw_xml == "<entry name='legacy'/>", "legacy construction must preserve supplied XML"
    assert legacy._appendix_element is None
