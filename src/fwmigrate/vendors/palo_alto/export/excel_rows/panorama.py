"""Excel rows for explicit Panorama scope metadata."""

from __future__ import annotations

import json
from typing import Any, Iterator

from .shared import _PANExcelContext, _base, _text


def _panorama_scope_rows(context: _PANExcelContext) -> Iterator[dict[str, Any]]:
    for item in context.config.panorama_scopes:
        row = _base(context, item, "panorama-scope")
        devices = [device.model_dump(mode="json", exclude_none=True) for device in item.devices] if item.devices is not None else None
        row.update({
            "Kind": item.kind,
            "Parent Device Group": item.parent_device_group,
            "Devices": json.dumps(devices, ensure_ascii=False) if devices is not None else None,
            "Templates": _text(item.templates),
            "Reference Templates": _text(item.reference_templates),
            "Description": item.description,
            "Software Version": item.software_version,
            "Authorization Code Configured": item.authorization_code_configured,
            "Settings": _text(item.settings),
            "User Group Source": _text(item.user_group_source),
        })
        yield row
