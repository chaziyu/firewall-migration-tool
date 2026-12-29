import json

from fwmigrate.collection.contracts import CollectedSource
from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.relationships.references import build_reference_index, ReferenceKind
from tests.vendors.fortigate.test_scope_propagation import SOURCE


def test_collection_snapshot_rebuilds_scope_and_references_without_secrets():
    source = SOURCE + """config system admin
 edit operator
  set password synthetic-test-password
 next
end
"""
    snapshot = make_snapshot(CollectedSource("fortigate", source, "synthetic", "ssh"))
    encoded = json.dumps(snapshot).encode()
    assert b"synthetic-test-password" not in encoded
    restored = parse_snapshot(encoded)
    before = extract_fortigate_config(parse_fortigate_config(snapshot["source_text"]))
    after = extract_fortigate_config(parse_fortigate_config(restored.source_text))
    assert [r.identity for r in before.source_objects] == [r.identity for r in after.source_objects]
    for extracted in (before, after):
        index = build_reference_index(extracted.config)
        assert index.get(ReferenceKind.INTERFACE, vdom="red", name="port1") is not None
        assert index.get(ReferenceKind.INTERFACE, vdom="root", name="port1") is None
