"""Contract tests for source intake, detection, decoding, and dependency wiring."""

from __future__ import annotations

import pytest

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.dependencies import build_application_dependencies
from fwmigrate.application.errors import SourceDecodeError, SourceLimitError, ValidationError
from fwmigrate.application.source.detection import VendorAutoDetectError, detect_source_vendor
from fwmigrate.application.source.intake import (
    SourceIntakeService,
    compute_source_digest,
    decode_configuration,
)
from fwmigrate.infrastructure.cache import AnalysisCache, SealedSourceStore, SourceSessionStore
from fwmigrate.source_reporting import source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters


def test_decode_configuration_accepts_utf8_and_rejects_invalid_bytes():
    assert decode_configuration(b"config system global\nend\n") == "config system global\nend\n"
    with pytest.raises(SourceDecodeError):
        decode_configuration(b"bad-\xff-utf8")


def test_detect_source_vendor_precedence_and_errors():
    assert detect_source_vendor("#config-version=FGT60F-7.4.3\n", "fw.conf") == "fortigate"
    assert detect_source_vendor("<config/>", "fw.xml") == "palo_alto"
    assert detect_source_vendor("set system host-name srx1\n", "fw.set") == "juniper_srx"
    assert detect_source_vendor('{"format":"fwmigrate-collection-snapshot-v1","vendor":"fortigate"}', "snap.json") == "fortigate"
    with pytest.raises(VendorAutoDetectError):
        detect_source_vendor("not json", "unknown.json")
    with pytest.raises(VendorAutoDetectError):
        detect_source_vendor("plain text", "unknown.bin")


def test_build_application_dependencies_disables_cache_stores_when_use_cache_false():
    register_builtin_source_reporters()
    base = build_application_dependencies(
        source_reporters=source_reporters,
        analysis_cache=AnalysisCache(),
        sealed_source_store=SealedSourceStore(),
        source_session_store=SourceSessionStore(),
    )
    uncached = build_application_dependencies(base=base, use_cache=False)
    assert uncached.analysis_cache is None
    assert uncached.sealed_source_store is None
    assert uncached.source_session_store is None
    assert uncached.session_coordinator is None


def test_intake_size_limit_and_missing_input_validation():
    register_builtin_source_reporters()
    deps = build_application_dependencies(source_reporters=source_reporters, use_cache=False)
    service = SourceIntakeService(deps)

    exact = b"config system global\nend\n"
    result = service.analyze(SourceInput(vendor="fortigate", raw_bytes=exact, filename="fg.conf", max_bytes=len(exact)))
    assert result.source_digest == compute_source_digest(exact.decode("utf-8"), "fortigate")

    with pytest.raises(SourceLimitError):
        service.analyze(SourceInput(vendor="fortigate", raw_bytes=exact, filename="fg.conf", max_bytes=len(exact) - 1))

    with pytest.raises(ValidationError):
        service.analyze(SourceInput(vendor="fortigate"))

    with pytest.raises(ValidationError):
        service.analyze(SourceInput(vendor="fortigate", source_digest="not-a-digest"))

    with pytest.raises(ValidationError):
        service.analyze(SourceInput(vendor="fortigate", evidence="not-json{"))
