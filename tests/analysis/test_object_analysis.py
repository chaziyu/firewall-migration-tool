from fwmigrate.analysis.objects.duplicates import find_potential_duplicates
from fwmigrate.analysis.objects.migration_readiness import migration_readiness
from fwmigrate.analysis.objects.overlaps import find_address_overlaps
from fwmigrate.analysis.objects.usage import object_usage


def _row(name, object_id, value, kind="ip_subnet", scope="root"):
    return {"name": name, "object_id": object_id, "normalized_value": value,
            "address_kind": kind, "scope_id": scope, "source_section": "firewall address"}


def test_duplicates_and_overlaps_distinguish_scopes_and_static_spaces():
    rows = [
        _row("NETWORK", "one", "192.0.2.0/24"),
        _row("HOST", "two", "192.0.2.10/32", "ip_host"),
        _row("NETWORK", "three", "192.0.2.0/24", scope="branch"),
        _row("HOST_RANGE", "four", "192.0.2.10-192.0.2.10", "ip_range"),
    ]
    duplicates = find_potential_duplicates(rows)
    assert any(item["duplicate_kind"] == "equivalent_address_set" for item in duplicates)
    page = find_address_overlaps(rows, limit=5)
    assert [(item["left_object_id"], item["right_object_id"], item["relation"]) for item in page["results"]] == [
        ("one", "four", "contains"), ("one", "two", "contains"), ("four", "two", "equal"),
    ]


def test_overlap_pagination_and_analysis_uncertainty_are_explicit():
    rows = [_row(str(i), str(i), f"10.0.0.{i}/32", "ip_host") for i in range(4)]
    assert find_address_overlaps(rows, limit=1)["has_more"] is False
    overlaps = [_row(str(i), str(i), "10.0.0.0/8") for i in range(5)]
    assert find_address_overlaps(overlaps, limit=2)["has_more"] is True
    refs = [{"target_object_id": "one", "resolution_status": "unresolved"}]
    assert object_usage("one", refs, coverage_complete=True)["usage_status"] == "unverified"
    assert object_usage("two", [], coverage_complete=False)["usage_status"] == "unverified"
    assert migration_readiness("one", None)["migration_readiness"] == "unverified"
    assert migration_readiness("one", {"one": {"status": "supported", "reference": "planner"}})["migration_readiness"] == "supported"


def test_rank_counts_and_pages_match_exhaustive_scoped_pairs():
    from itertools import combinations
    from random import Random

    from fwmigrate.analysis.objects.duplicates import static_interval
    from fwmigrate.analysis.objects.usage_index import UsageIndex
    from fwmigrate.analysis.objects.workspace import AddressWorkspace

    rng = Random(5)
    rows = []
    for i in range(50):
        start = rng.randrange(10)
        end = rng.randrange(start, 15)
        rows.append(_row(f"host-{i}", str(i), f"10.0.0.{start}-10.0.0.{end}", "ip_range"))
    rows.extend([_row("host-0", "other", "10.0.0.0/24", scope="branch"),
                 _row("dynamic", "d", "", "dynamic"),
                 _row("v6", "v6", "2001:db8::/64"), _row("v6host", "h6", "2001:db8::1/128")])
    workspace = AddressWorkspace(rows, UsageIndex([], True))
    expected = {}
    for a, b in combinations(rows, 2):
        x, y = static_interval(a), static_interval(b)
        if not x or not y or x[0] != y[0] or a["scope_id"] != b["scope_id"] or x[1] > y[2] or y[1] > x[2]:
            continue
        contains = (x[1] <= y[1] and y[2] <= x[2]) or (y[1] <= x[1] and x[2] <= y[2])
        expected[frozenset([a["object_id"], b["object_id"]])] = "equal" if x == y else "contains" if contains else "partial_overlap"
    pairs = []
    for offset in range(0, len(expected), 17):
        page = workspace.query("overlaps", {}, offset, 17)
        assert sum(page["summary"].values()) == page["total"] == len(expected)
        assert page["coverage"]["excluded"] == 1
        pairs.extend(page["results"])
    assert len(pairs) == len(expected)
    assert {frozenset([p["left_object_id"], p["right_object_id"]]): p["relation"] for p in pairs} == expected
    review = workspace.query("overlaps", {"filter": "review"}, 0, 100)
    assert review["total"] == len(expected) - review["summary"]["contains"]
    group = workspace.query("overlaps", {"filter": "contains", "family": "6", "search": "v6host"}, 0, 1)
    assert group["results"][0]["count"] == 1
    children = workspace.query("overlaps", {"filter": "contains", "parent": "v6"}, 0, 1)
    assert children["results"][0]["right_object_id"] == "h6"
    assert workspace.query("overlaps", {"focus": "h6", "filter": "containing"}, 0, 1)["total"] == 1
    assert workspace.query("overlaps", {"focus": "v6", "filter": "contained"}, 0, 1)["total"] == 1
    assert workspace.query("overlaps", {"scope": "branch"}, 0, 1)["total"] == 0
    assert workspace.query("usage", {"filter": "unverified"}, 0, 5)["results"][0]["object_id"] == "d"


def test_uncertain_cycles_and_duplicate_group_identity():
    from fwmigrate.analysis.objects.usage_index import UsageIndex
    from fwmigrate.analysis.objects.workspace import AddressWorkspace

    edges = [dict(source_object_id=src, target_object_id=dst, resolution_status=status) for src, dst, status in (
        ("inner", "host", "resolved"), ("outer", "inner", "resolved"), ("inner", "outer", "resolved"),
        ("policy", "outer", "resolved"), ("missing", None, "unresolved"), ("amb", None, "ambiguous"))]
    rows = [_row("same", "host", "192.0.2.1/32"), _row("same", "b", "192.0.2.1/32"),
            _row("same", "c", "192.0.2.1/32", scope="other")]
    rows[1]["associated_interface"] = "port1"
    workspace = AddressWorkspace(rows, UsageIndex(edges, True))
    duplicates = workspace.query("duplicates", {"filter": "duplicate_name"}, 0, 1)
    assert duplicates["summary"] == dict(duplicate_names=1, equivalent_groups=1, affected_objects=2)
    assert duplicates["results"][0]["members"][1]["associated_interface"] == "port1"
    usage = workspace.query("usage", {"focus": "host", "uncertain": True}, 0, 1)
    assert usage["coverage"]["cycles"] == 1 and len(usage["coverage"]["evidence"]) == 2
    assert usage["results"][0]["indirect_count"] == 2
    assert workspace.query("usage", {"focus": "b"}, 0, 1)["results"][0]["usage_status"] == "unverified"


def test_dense_equal_ranges_are_counted_without_pair_materialization():
    from fwmigrate.analysis.objects.usage_index import UsageIndex
    from fwmigrate.analysis.objects.workspace import AddressWorkspace

    count = 1000
    workspace = AddressWorkspace([_row(str(i), str(i), "192.0.2.0/24") for i in range(count)], UsageIndex([], True))
    total = count * (count - 1) // 2
    page = workspace.query("overlaps", {"filter": "equal"}, total - 1, 25)
    assert page["summary"]["equal"] == total and len(page["results"]) == 1
    assert not page["has_more"]
    assert len(workspace.overlaps("", "", "", "").blocks) == count - 1


def test_duplicate_hygiene_candidates_preserve_names_scope_and_review_boundary():
    from fwmigrate.analysis.objects.duplicates import duplicate_hygiene_findings

    rows = [_row("DNS", "a", "192.0.2.10/32", "ip_host"),
            _row("AD", "b", "192.0.2.10/32", "ip_host"),
            _row("Remote", "c", "192.0.2.10/32", "ip_host", scope="branch"),
            _row("Subnet", "d", "192.0.2.0/24")]
    findings = duplicate_hygiene_findings(rows)
    assert len(findings) == 1
    assert findings[0]["target"] == "DNS, AD"
    assert findings[0]["severity"] == "Info"
    assert "root · 192.0.2.10/32" in findings[0]["details"]
    assert "Review references" in findings[0]["details"]


def test_focused_workspace_does_not_analyze_every_objects_usage():
    from fwmigrate.analysis.objects.workspace import AddressWorkspace

    class Usage:
        complete = True
        uncertain = ()
        cycles = ()

        def __init__(self):
            self.calls = []

        def describe(self, oid, static):
            self.calls.append(oid)
            return {"usage_status": "no_references_found", "direct_count": 0, "indirect_count": 0}

    usage = Usage()
    workspace = AddressWorkspace([_row(str(i), str(i), "192.0.2.1/32") for i in range(10)], usage)
    assert not usage.calls
    assert "duplicates" not in workspace.__dict__
    assert workspace.public("3")["usage_status"] == "no_references_found"
    assert usage.calls == ["3"]
