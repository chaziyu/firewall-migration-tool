from __future__ import annotations

from dataclasses import fields
from functools import lru_cache
from typing import Any

from ..identity import source_identity

_PREVIEW_RECORD_LIMIT = 200


@lru_cache(maxsize=256)
def _dataclass_field_names(cls: type[Any]) -> tuple[str, ...]:
    return tuple(f.name for f in fields(cls))


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if hasattr(value, "model_dump"):
        return value.model_dump()
    value_type = type(value)
    if hasattr(value_type, "__dataclass_fields__"):
        return {
            name: _jsonable(getattr(value, name))
            for name in _dataclass_field_names(value_type)
        }
    return value


def review(
    item: Any,
    identity: tuple,
    scope_id: str,
    *,
    identity_reviews,
    review_fallbacks,
    reviews,
) -> list[str]:
    name = getattr(item, "name", None)
    path = getattr(item, "source_path", None)
    return [
        *identity_reviews.get(identity, []),
        *(
            reviews.get((scope_id, path, name), [])
            or (review_fallbacks.get((scope_id, name), []) if path is None else [])
        ),
    ]


def source_row(item: Any, *, review, scope_fields) -> dict[str, Any]:
    fields = item.model_dump(
        mode="json", exclude={"scope", "raw_extra", "explicit_fields", "public_key"}
    )
    identity = source_identity(item)
    scope = scope_fields(item)
    # Child metadata uses the same report key as parent metadata; keep the API alias.
    for name in ("client_authentication", "client_configs"):
        for child in fields.get(name) or ():
            child["additional_settings"] = child["raw_extra"]
    fields["source_identity"] = list(identity)
    fields["additional_settings"] = item.raw_extra
    fields["explicit_fields"] = sorted(item.explicit_fields)
    fields["review"] = review(item, identity, scope["scope"])
    fields.update(scope)
    return fields
