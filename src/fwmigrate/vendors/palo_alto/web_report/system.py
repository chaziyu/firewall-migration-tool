from __future__ import annotations

from typing import Any


def vulnerability_rows(*, config, source_row) -> list[dict[str, Any]]:
    return [
        {
            **source_row(item),
            "rules": len(item.rules or ()),
            "exceptions": len(item.exceptions or ()),
            "rule_details": [rule.model_dump(mode="json") for rule in item.rules or ()],
            "exception_details": [
                rule.model_dump(mode="json") for rule in item.exceptions or ()
            ],
        }
        for item in config.security.vulnerability_profiles
    ]
