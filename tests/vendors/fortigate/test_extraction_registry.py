"""Contracts for unified section ownership and model metadata."""

from dataclasses import replace

import pytest

from fwmigrate.vendors.fortigate.command_evaluator import FieldShape
from fwmigrate.vendors.fortigate.extraction.registry import (
    SECTION_REGISTRY, SECTIONS, TYPED_SECTIONS, validate_sections,
)
from fwmigrate.vendors.fortigate.extraction.schema import infer_shape


def test_catalogue_owns_every_path_and_preserves_inventory_order():
    assert len(SECTION_REGISTRY) == len(TYPED_SECTIONS)
    assert [s.inventory_order for s in TYPED_SECTIONS] == list(range(len(TYPED_SECTIONS)))
    assert len({s.order for s in SECTIONS}) == len(SECTIONS)
    validate_sections(SECTION_REGISTRY)


def test_invalid_destinations_and_ownership_are_rejected():
    spec = SECTION_REGISTRY["firewall ippool"]
    for invalid in (
        replace(spec, destination=("nat", "missing")),
        replace(spec, owner="missing"),
        replace(spec, model=None, cli_fields=()),
        replace(spec, filter_value="invalid"),
    ):
        with pytest.raises(ValueError):
            validate_sections({invalid.path: invalid})


def test_cli_shapes_are_bounded_by_source_metadata():
    spec = SECTION_REGISTRY["firewall ippool"]
    assert spec.fields["startport"] is FieldShape.INTEGER
    assert spec.fields["exclude-ip"] is FieldShape.LIST
    assert spec.fields["block-size"] is FieldShape.INTEGER
    assert "address-family" not in spec.fields
    assert infer_shape(str | None) is FieldShape.SCALAR
    assert infer_shape(list[int]) is FieldShape.INTEGER_LIST
    assert infer_shape(bool) is None
