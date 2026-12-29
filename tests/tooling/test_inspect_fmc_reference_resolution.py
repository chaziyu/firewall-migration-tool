from types import SimpleNamespace

from scripts.diagnostics.inspect_fmc_reference_resolution import add_resolution


def test_resolution_summary_excludes_source_values():
    summary = {"revisions": 0, "resolved_explicit_name": 0, "resolved_without_explicit_name": 0,
               "resolved": {}, "issues": {}}
    from collections import Counter

    summary["resolved"] = Counter()
    summary["issues"] = Counter()
    derived = SimpleNamespace(
        resolved_references=[{"field": "members", "kind": "NETWORK_ADDRESS", "target_name": "private-name",
                              "target_id": "private-id", "target_name_explicit": True}],
        unresolved_references=[SimpleNamespace(field="members", status="UNRESOLVED", reason="unresolved",
                                               reference_id="private-id")],
    )
    add_resolution(summary, derived)
    assert summary["resolved"]["members.NETWORK_ADDRESS"] == 1
    assert summary["issues"]["members.UNRESOLVED.unresolved"] == 1
    assert "private" not in repr(summary)
