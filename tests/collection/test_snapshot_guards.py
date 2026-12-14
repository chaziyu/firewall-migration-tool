from types import SimpleNamespace

import pytest

from fwmigrate.collection import (
    CollectedSource,
    CollectionPart,
    CollectionStatus,
)
from fwmigrate.collection.snapshot import make_snapshot
from fwmigrate.web import create_app
from fwmigrate.web_support.request_source import (
    _require_complete_collection,
    analyze_request_source,
)


@pytest.mark.parametrize(
    "status,parts",
    [
        (CollectionStatus.PARTIAL, (CollectionPart("policies", "PARTIAL", False),)),
        (CollectionStatus.SUCCESS, (CollectionPart("policies", "PARTIAL", False),)),
    ],
)
def test_incomplete_collection_parts_never_become_migration_source(status, parts):
    snapshot = make_snapshot(
        CollectedSource(
            "fortigate",
            "config system interface\nend\n",
            "synthetic-partial.conf",
            "ssh",
            status=status,
            parts=parts,
        )
    )
    with create_app({"TESTING": True}).test_request_context("/"):
        entry = analyze_request_source({"source": snapshot}, "fortigate")

        with pytest.raises(ValueError, match="complete live collection"):
            _require_complete_collection(entry)


def test_complete_empty_collection_part_is_accepted():
    snapshot = make_snapshot(
        CollectedSource(
            "fortigate",
            "config system interface\nend\n",
            "synthetic-empty.conf",
            "ssh",
            parts=(CollectionPart("optional-section", "EMPTY", True, 0),),
        )
    )
    with create_app({"TESTING": True}).test_request_context("/"):
        _require_complete_collection(analyze_request_source({"source": snapshot}, "fortigate"))


def test_empty_collection_metadata_on_native_file_is_not_misclassified():
    entry = SimpleNamespace(collection_status=None, evidence={"vendor": "fortigate"})
    _require_complete_collection(entry)
