"""Shared domain-neutral assertions for tests."""

from __future__ import annotations

from collections.abc import Iterable
from pydantic import BaseModel


def assert_no_secrets(payload: object, secrets: Iterable[str]) -> None:
    """Assert that none of ``secrets`` appear in serialized ``payload``."""
    serialized = payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else str(payload)
    for secret in secrets:
        assert secret not in serialized, f"Secret sentinel leaked into output: {secret}"


def assert_source_contract(model, config) -> None:
    """Assert common immutable vendor source-model contract attributes."""
    assert isinstance(model, BaseModel)
    assert isinstance(model.raw_extra, dict)
    assert isinstance(model.explicit_fields, set)
    assert model.source_path
    assert model.scope is not None
    assert config.source_inventory
    assert any(record.source_path == model.source_path for record in config.source_inventory)
