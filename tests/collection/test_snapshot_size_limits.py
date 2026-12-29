"""Regression tests for centralized snapshot size-limit enforcement."""

from __future__ import annotations

import json

import pytest

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.dependencies import build_application_dependencies
from fwmigrate.application.errors import SourceLimitError
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.collection.contracts import CollectedSource, CollectionStatus
from fwmigrate.collection.snapshot import (
    FORMAT,
    _json_value_encoded_size,
    make_snapshot,
    parse_snapshot,
    parse_snapshot_data,
    validate_snapshot_size,
)
import fwmigrate.collection.snapshot as snapshot_mod
from fwmigrate.vendors.cisco_ftd.ingestion import read_fmc_snapshot
import fwmigrate.vendors.cisco_ftd.ingestion.snapshot_reader as snapshot_reader_mod


def _base_envelope(source_text: str, *, vendor_id: str = "fortigate", metadata: dict | None = None) -> dict:
    return {
        "format": FORMAT,
        "vendor_id": vendor_id,
        "source_name": "synthetic.conf",
        "collection_method": "ssh",
        "status": CollectionStatus.SUCCESS.value,
        "metadata": metadata if metadata is not None else {},
        "parts": [],
        "warnings": [],
        "source_text": source_text,
    }


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"a": "hello", "b": 123, "c": True, "d": False, "e": None, "f": [1, 2.5, "x"]},
        {"text": 'quote"slash\\newline\nreturn\rtab\tback\bform\f'},
        {"ctrl": "\x00\x01\x07\x0b\x0e\x1f"},
        {"unicode": "中文日本語한국어 — café résumé"},
        {"emoji": "😀🔥🚀 firewall 🛡️"},
        {"nested": {"k1": [{"k2": "v2"}, {"k3": [True, None, "a\nb\"c"]}]}},
    ],
)
def test_exact_json_size_matches_stdlib_dumps(payload):
    expected = len(json.dumps(payload, ensure_ascii=True).encode("utf-8"))
    actual = _json_value_encoded_size(payload, expected + 1024)
    assert actual == expected


def test_validate_snapshot_size_rejects_escaped_string_expansion(monkeypatch):
    # Raw source_text is 40% of limit (would bypass the old MAX_BYTES // 2 check),
    # but control characters expand 6x when JSON-escaped (\u0000).
    limit = 1_000
    payload = _base_envelope("\x00" * 400)
    assert len(payload["source_text"].encode("utf-8")) < limit // 2
    assert len(json.dumps(payload, ensure_ascii=True).encode("utf-8")) > limit

    with pytest.raises(ValueError, match="size limit"):
        validate_snapshot_size(payload, max_bytes=limit)

    monkeypatch.setattr(snapshot_mod, "MAX_BYTES", limit)
    with pytest.raises(ValueError, match="size limit"):
        parse_snapshot_data(payload)


def test_validate_snapshot_size_rejects_unicode_expansion(monkeypatch):
    # Emoji takes 4 UTF-8 bytes, but 12 bytes as JSON surrogate pair (\uXXXX\uYYYY).
    limit = 1_000
    payload = _base_envelope("😀" * 100)
    assert len(payload["source_text"].encode("utf-8")) == 400 < limit // 2
    assert len(json.dumps(payload, ensure_ascii=True).encode("utf-8")) > limit

    with pytest.raises(ValueError, match="size limit"):
        validate_snapshot_size(payload, max_bytes=limit)

    # Raw UTF-8 JSON bytes fit under limit, yet re-escaped snapshot exceeds limit.
    raw_utf8 = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    assert len(raw_utf8) < limit
    monkeypatch.setattr(snapshot_mod, "MAX_BYTES", limit)
    with pytest.raises(ValueError, match="size limit"):
        parse_snapshot(raw_utf8)


def test_validate_snapshot_size_rejects_oversized_metadata_and_bytes():
    limit = 500
    oversized_meta = _base_envelope("ok", metadata={"domain": "a" * 600})
    with pytest.raises(ValueError, match="size limit"):
        validate_snapshot_size(oversized_meta, max_bytes=limit)
    with pytest.raises(ValueError, match="size limit"):
        validate_snapshot_size(b"x" * (limit + 1), max_bytes=limit)
    with pytest.raises(ValueError, match="size limit"):
        validate_snapshot_size("😀" * 200, max_bytes=limit)


def test_validate_snapshot_size_rejects_malformed_metadata():
    cyclic: dict = {}
    cyclic["self"] = cyclic
    with pytest.raises(ValueError, match="Malformed"):
        validate_snapshot_size(cyclic, max_bytes=10_000)

    with pytest.raises(ValueError, match="Malformed"):
        validate_snapshot_size({"bad": object()}, max_bytes=10_000)

    deep: dict = {"leaf": "x"}
    for _ in range(80):
        deep = {"next": deep}
    with pytest.raises(ValueError, match="Malformed"):
        validate_snapshot_size(deep, max_bytes=10_000)


def test_make_snapshot_and_intake_enforce_escaped_limit_without_full_dumps(monkeypatch):
    limit = 1_000
    monkeypatch.setattr(snapshot_mod, "MAX_BYTES", limit)
    import fwmigrate.application.source.intake as intake_mod

    monkeypatch.setattr(intake_mod, "MAX_BYTES", limit)

    source = CollectedSource(
        vendor_id="fortigate",
        source_text='"' * 450,
        source_name="escaped.conf",
        method="ssh",
        status=CollectionStatus.SUCCESS,
    )
    with pytest.raises(ValueError, match="size limit"):
        make_snapshot(source)

    deps = build_application_dependencies()
    service = SourceIntakeService(deps)
    evidence = _base_envelope('"' * 450)
    with pytest.raises(SourceLimitError):
        service.analyze(SourceInput(vendor="fortigate", evidence=evidence))


def test_read_fmc_snapshot_enforces_size_limit_for_str_bytes_and_payload(monkeypatch):
    limit = 500
    monkeypatch.setattr(snapshot_reader_mod, "MAX_BYTES", limit)
    oversized_text = json.dumps({"format": "cisco-fmc-rest-export-v1", "pad": "x" * 600})
    with pytest.raises(ValueError, match="size limit"):
        read_fmc_snapshot(oversized_text)
    with pytest.raises(ValueError, match="size limit"):
        read_fmc_snapshot(oversized_text.encode("utf-8"))
    with pytest.raises(ValueError, match="size limit"):
        read_fmc_snapshot("", payload={"format": "cisco-fmc-rest-export-v1", "pad": "x" * 600})
