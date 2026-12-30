import json
from collections import Counter
from pathlib import Path

from scripts.benchmarks.fortigate_relationships_snapshot import DEFAULT_FIXTURES
from scripts.benchmarks.fortigate_relationships_inventory import _registration_inventory

from fwmigrate.vendors.fortigate.extraction.coverage import build_typed_source_inventory
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind, build_reference_index


REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
BASELINE_PATH = REPOSITORY_ROOT / "scripts/benchmarks/baselines/fortigate_relationships_r1_snapshot.json"
INVENTORY_PATH = REPOSITORY_ROOT / "scripts/benchmarks/baselines/fortigate_relationships_r1_inventory.json"


def _fixture_source(name: str) -> str:
    if name == "r1-managed-switch-topology":
        from scripts.benchmarks.benchmark_fortigate_topology_scaling import make_source

        return make_source(5).replace(
            'set name "bench-switch-0004"', 'set name "bench-switch-0000"', 1,
        ) + '''
config firewall addrgrp
    edit "R1-CYCLE-A"
        set member "R1-CYCLE-B"
    next
    edit "R1-CYCLE-B"
        set member "R1-CYCLE-A"
    next
end
'''
    path = REPOSITORY_ROOT / "tests" / "fixtures" / "fortigate" / name
    return path.read_text(encoding="utf-8")


def _scope_value(scope):
    return {"kind": scope.kind, "vdom": scope.vdom}


def _registration_snapshot(config, index):
    identities_by_object = {}
    for records in build_typed_source_inventory(config).values():
        for record in records:
            identities_by_object.setdefault(id(record.model), []).append({
                "scope": _scope_value(record.identity.scope),
                "source_path": record.identity.source_path,
                "object_name": record.identity.object_name,
                "parent_objects": list(record.identity.parent_objects),
            })

    first_by_key = {}
    occurrence_counts = Counter()
    for key, candidate in index.iter_candidates():
        base_key = (key.scope, key.kind, key.name)
        first_by_key.setdefault(base_key, candidate.target)
        occurrence_counts[base_key] += 1

    candidates = [
        {
            "scope": _scope_value(scope),
            "kind": kind.value,
            "name": name,
            "identity": sorted(
                identities_by_object.get(id(target), ()),
                key=lambda item: json.dumps(item, sort_keys=True),
            ),
        }
        for (scope, kind, name), target in first_by_key.items()
    ]
    candidates.sort(key=lambda item: (
        item["scope"]["kind"], item["scope"]["vdom"] or "", item["kind"], item["name"],
    ))
    duplicate_counts = Counter(
        (item.kind.value, item.vdom, item.name) for item in index.iter_duplicates()
    )
    duplicates = [
        {"kind": kind, "scope": vdom, "name": name, "occurrences": count + 1}
        for (kind, vdom, name), count in sorted(duplicate_counts.items())
    ]
    return candidates, duplicates, occurrence_counts


def test_registration_candidates_and_duplicates_match_r1_fixtures():
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))["fixtures"]
    for fixture_name in DEFAULT_FIXTURES:
        config = extract_fortigate_config(parse_fortigate_config(_fixture_source(fixture_name))).config
        index = build_reference_index(config)
        actual_candidates, actual_duplicates, actual_counts = _registration_snapshot(config, index)
        expected = baseline[fixture_name]

        assert actual_candidates == expected["candidates"], fixture_name
        assert actual_duplicates == expected["duplicate_occurrences"], fixture_name
        expected_counts = {
            (item["scope"]["kind"], item["scope"]["vdom"], item["kind"], item["name"]): 1
            for item in expected["candidates"]
        }
        for duplicate in expected["duplicate_occurrences"]:
            scope_kind = "global" if duplicate["scope"] == "global" else "vdom"
            scope_vdom = None if scope_kind == "global" else duplicate["scope"]
            key = (scope_kind, scope_vdom, duplicate["kind"], duplicate["name"])
            expected_counts[key] = duplicate["occurrences"]
        actual_counts_by_key = {
            (scope.kind, scope.vdom, kind.value, name): count
            for (scope, kind, name), count in actual_counts.items()
        }
        assert actual_counts_by_key == expected_counts, fixture_name


def test_registration_coverage_matches_all_reference_kind_inventory():
    inventory = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))
    inventory_kinds = {item["name"] for item in inventory["reference_kinds"]}
    assert inventory_kinds == {kind.name for kind in ReferenceKind}
    assert len(inventory_kinds) == 67
    assert all(item["registration_status"] != "unregistered" for item in inventory["reference_kinds"])
    sla = next(item for item in inventory["reference_kinds"] if item["name"] == "SDWAN_HEALTH_CHECK_SLA")
    assert sla["registration_status"] == "parent_scoped_special_resolver"

    registration_path = REPOSITORY_ROOT / "src/fwmigrate/vendors/fortigate/relationships/references/registration.py"
    registered_kinds = {item["kind"] for item in _registration_inventory(registration_path)}
    assert registered_kinds == inventory_kinds - {"SDWAN_HEALTH_CHECK_SLA"}


def test_registration_and_candidate_index_have_separate_ownership():
    from fwmigrate.vendors.fortigate.relationships.references import index
    from fwmigrate.vendors.fortigate.relationships.references.registration import build_reference_index

    assert callable(build_reference_index)
    assert hasattr(index, "ReferenceIndex")
    assert not hasattr(index, "build_reference_index")
