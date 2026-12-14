"""Transport-independent device connection testing and target discovery."""

from __future__ import annotations

from typing import Any

from fwmigrate.application.contracts import CollectionRequest
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ExternalServiceError, ValidationError
from fwmigrate.collection import CollectionError


class CollectionConnectionService:
    """Validates collection options and runs connection tests or discovery."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def _validate(self, request: CollectionRequest) -> tuple[Any, Any]:
        collector = self.deps.source_collectors.get(request.vendor)
        options = collector.validate_options(request.params)
        return collector, options

    def test_connection(self, request: CollectionRequest) -> dict[str, Any]:
        collector, options = self._validate(request)
        try:
            collector.test_connection(options)
        except CollectionError as exc:
            if collector.vendor_id == "cisco_asa":
                raise ExternalServiceError("ASA connection or configuration-read authorization failed.") from exc
            raise ExternalServiceError("Connection failed. Check the device and credentials.") from exc
        except Exception as exc:
            raise ExternalServiceError("Connection failed. Check the device and credentials.") from exc
        return {"success": True, "status": "CONNECTED"}

    def discover_targets(self, request: CollectionRequest) -> dict[str, Any]:
        collector, options = self._validate(request)
        discover_fn = getattr(collector, "discover", None)
        if not callable(discover_fn):
            raise ValidationError("Target discovery is not supported for this vendor.")
        try:
            discovery = discover_fn(options)
        except CollectionError as exc:
            raise ExternalServiceError("Discovery failed. Check the device and credentials.") from exc
        except Exception as exc:
            raise ExternalServiceError("Discovery failed. Check the device and credentials.") from exc
        return {"success": True, "discovery": discovery}
