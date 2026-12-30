"""Ownership, dispatch and schema linkage contracts for the catalogue."""

import json
import sys
from dataclasses import replace
from importlib import import_module
from importlib.util import find_spec
from inspect import signature
from pathlib import Path

import pytest

from fwmigrate.vendors.fortigate.extraction.binding import validate_bindings
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.extraction.registry import (
    BINDINGS,
    BINDINGS_BY_ID,
    SOURCE_ONLY_PATHS,
    TYPED_SOURCE_SPECS,
)
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.section_registry import SECTION_REGISTRY

ROOT = Path(__file__).resolve().parents[3]


def test_catalogue_owns_all_typed_paths_once():
    paths = [path for binding in BINDINGS for path in binding.source_paths]
    assert len(paths) == len(set(paths))
    assert set(paths) | SOURCE_ONLY_PATHS == set(SECTION_REGISTRY)
    assert len(BINDINGS_BY_ID) == len(BINDINGS)
    assert [spec.inventory_order for spec in TYPED_SOURCE_SPECS] == list(range(len(TYPED_SOURCE_SPECS)))
    validate_bindings(BINDINGS, SECTION_REGISTRY, SOURCE_ONLY_PATHS)


def test_handlers_and_desktop_targets_use_canonical_modules():
    from scripts.build.build_nuitka_modules import TARGET_MODULES

    for binding in BINDINGS:
        module = import_module(binding.handler.__module__)
        assert getattr(module, binding.handler.__name__) is binding.handler
    for module in TARGET_MODULES:
        if module.startswith("fwmigrate.vendors.fortigate.extraction."):
            assert find_spec(module) is not None, module
    try:
        obsolete_registry = find_spec(
            "fwmigrate.vendors.fortigate.extraction.selected_sections.registry"
        )
    except ModuleNotFoundError:
        obsolete_registry = None
    assert obsolete_registry is None


def test_dispatch_matches_accepted_order_and_arguments():
    baseline = json.loads((ROOT / "scripts/benchmarks/baselines/fortigate_extraction_e4_dispatch.json").read_text())
    expected = [
        {"binding_id": binding.binding_id, "arguments": list(args)}
        for binding in BINDINGS for args in binding.invocations
    ]
    assert expected == baseline
    by_code = {binding.handler.__code__: binding for binding in BINDINGS}
    parameters = {
        binding.binding_id: tuple(signature(binding.handler).parameters)[2:]
        for binding in BINDINGS
    }
    actual = []

    def profile(frame, event, arg):
        if event == "call" and (binding := by_code.get(frame.f_code)) is not None:
            actual.append({
                "binding_id": binding.binding_id,
                "arguments": [frame.f_locals[name] for name in parameters[binding.binding_id]],
            })

    previous = sys.getprofile()
    try:
        sys.setprofile(profile)
        extract_fortigate_config(parse_fortigate_config(""))
    finally:
        sys.setprofile(previous)
    assert actual == baseline


def test_invalid_ownership_and_selectors_are_rejected():
    binding = BINDINGS[0]
    spec = binding.projections[0]
    single = replace(binding, projections=(spec,))
    primitive = {spec.source_path: object()}
    validate_bindings((single,), primitive)
    with pytest.raises(ValueError, match="Duplicate binding"):
        validate_bindings((single, replace(single, order=9999)), primitive)
    with pytest.raises(ValueError, match="Duplicate source ownership"):
        validate_bindings((single, replace(single, binding_id="other", order=9999)), primitive)
    with pytest.raises(ValueError, match="Missing primitive schema"):
        validate_bindings((single,), {})
    with pytest.raises(ValueError, match="Incomplete binding"):
        validate_bindings((replace(single, handler=None),), primitive)
    with pytest.raises(ValueError, match="Invalid invocation"):
        validate_bindings((replace(single, invocations=(("unexpected",) * 20,)),), primitive)
    for invalid in (
        replace(spec, config_path=(binding.domain, "missing")),
        replace(spec, object_field="missing"),
        replace(spec, filter_field="address_family", filter_value="invalid"),
    ):
        with pytest.raises(ValueError, match="Invalid"):
            validate_bindings((replace(single, projections=(invalid,)),), primitive)


def test_multiple_projections_require_an_explicit_reason():
    binding = next(item for item in BINDINGS if item.binding_id == "objects.addresses")
    spec = binding.projections[0]
    other = replace(spec, config_path=("objects", "address_groups"), inventory_order=9999)
    multiple = replace(binding, projections=(spec, other))
    primitive = {spec.source_path: object()}
    with pytest.raises(ValueError, match="Undeclared"):
        validate_bindings((multiple,), primitive)
    documented = replace(multiple, multi_projection_paths=((spec.source_path, "Synthetic test"),))
    validate_bindings((documented,), primitive)
