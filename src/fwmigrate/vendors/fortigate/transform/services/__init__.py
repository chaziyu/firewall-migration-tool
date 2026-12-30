"""FortiGate service normalization interface."""
from .models import NormalizedService, NormalizedServiceGroup, ServiceTransformIssue, ServiceTransformResult
from .normalize import transform_services

__all__ = ["NormalizedService", "NormalizedServiceGroup", "ServiceTransformIssue", "ServiceTransformResult", "transform_services"]
