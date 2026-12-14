"""Transport-independent application error hierarchy."""

from __future__ import annotations


class ApplicationError(Exception):
    """Base class for transport-independent application errors."""


class ValidationError(ApplicationError, ValueError):
    """Raised when caller-supplied input fails validation."""


class SourceDecodeError(ValidationError):
    """Raised when uploaded source configuration cannot be decoded losslessly."""


class SourceLimitError(ValidationError):
    """Raised when source evidence exceeds its bounded size limit."""


class SourceCacheExpired(ApplicationError, ValueError):
    """Raised when a referenced source_digest is missing or expired from server RAM."""


class NotFoundError(ApplicationError, KeyError):
    """Raised when a requested vendor, migration pair, or resource is not registered."""


class ConflictError(ApplicationError, ValueError):
    """Raised when an operation conflicts with current state or approval requirements."""


class AccessDeniedError(ApplicationError, PermissionError):
    """Raised when a policy boundary forbids the requested operation."""


class ExternalServiceError(ApplicationError, RuntimeError):
    """Raised when an external device collection or upstream service fails."""
