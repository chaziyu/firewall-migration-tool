from __future__ import annotations

from types import SimpleNamespace

from fwmigrate.vendors.fortigate.fortios.defaults import CLI_REFERENCES, GENERAL_DEFAULTS
from fwmigrate.vendors.fortigate.transform.contracts import EvidenceOrigin
from fwmigrate.vendors.fortigate.transform.effective_values.resolver import classify_source_field


def _record(value=None, *, explicit=(), unset=(), raw=None):
    return SimpleNamespace(
        vdom="root",
        source_scope=None,
        cli_scope="vdom",
        explicit_fields=set(explicit),
        unset_fields=set(unset),
        raw_extra=raw or {},
        value=value,
        is_unset=lambda field: field in unset,
    )


def test_classifier_distinguishes_explicit_false_zero_unset_and_malformed() -> None:
    assert classify_source_field(_record(False, explicit=("value",)), "value").origin is EvidenceOrigin.EXPLICIT
    assert classify_source_field(_record(0, explicit=("value",)), "value").origin is EvidenceOrigin.EXPLICIT
    assert classify_source_field(_record(None, unset=("value",)), "value").origin is EvidenceOrigin.UNSET
    assert classify_source_field(_record(None, raw={"unparsed_value": "bad"}), "value").origin is EvidenceOrigin.MALFORMED


def test_default_catalogue_is_exact_release_scoped_and_cited() -> None:
    assert set(CLI_REFERENCES) == {"7.2.13", "7.4.6"}
    for fact in GENERAL_DEFAULTS:
        assert fact.version in CLI_REFERENCES
        assert fact.reference.startswith(CLI_REFERENCES[fact.version] + "#page=")
        assert fact.native_path.startswith("config ")
        assert fact.predicate
