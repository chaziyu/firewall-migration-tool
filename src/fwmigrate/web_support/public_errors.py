"""Explicit public validation messages; arbitrary exception text stays private."""

from fwmigrate.application.errors import (
    AccessDeniedError,
    ConflictError,
    ExternalServiceError,
    NotFoundError,
    SourceCacheExpired,
    SourceDecodeError,
    SourceLimitError,
    ValidationError,
)
from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError,
    ArtifactStorageBusyError,
)

# Only fixed literals with no customer values belong in this set.
_SAFE_VALIDATION_MESSAGES = frozenset({
    'A JSON object is required',
    'A migration artifact is required',
    'A signed design approval is required',
    'A signed deterministic draft is required',
    'A signed migration artifact is required',
    'A signed workspace envelope is required',
    'A workspace envelope is required',
    'A vendor-native source file or snapshot is required',
    'An interface confirmation request is required',
    'Access denied for this TSF job.',
    'Access denied for this TSF scan.',
    'Access denied for this TSF session.',
    'Approved design is stale or modified; prepare and review it again',
    'Approved designs require REVIEW_ONLY planning',
    'Artifact command count or SHA-256 does not match',
    'Artifact commands must be an array of strings',
    'Bundle source does not match the signed artifact',
    'Draft is stale; prepare and review the current configuration',
    'Draft operations require a signed engineer approval',
    'Explicitly include or approve all prerequisite groups',
    'Invalid source evidence',
    'Mapping YAML must contain an object',
    'Migration decision document must be fortigate -> palo_alto',
    'Migration decisions belong to a different source configuration',
    'Migration requires a complete live collection; this source is PARTIAL or FAILED.',
    'Review and approve the deterministic draft before building an artifact',
    'Select unique current proposal groups',
    'Search query is required',
    'Selected target device is not in the uploaded PAN-OS configuration',
    'Service name overrides must select current supported services',
    'Snapshot vendor does not match the requested vendor',
    'Source configuration exceeds the size limit.',
    'Source evidence must be an object',
    'TSF extraction budget exhausted. Close an archive first.',
    'Target-backed approval requires a selected PAN-OS device',
    'Target intent import is retired; use explicit draft mappings',
    'Unsupported migration decision document',
    'Unsupported migration rule',
    'Vendor-native source evidence is required',
    'Workspace envelope signature is invalid',
    'apply_to contains a decision outside the current server-validated rule scope',
    'apply_to must be a non-empty array of decision keys',
    'decision_keys must be a non-empty array',
    'decision_keys must contain unique strings',
    'draft overrides must be non-empty strings',
    'draft_overrides must select current decision keys',
    'enabled_policies must be an array of policy names',
    'enabled_policies must contain unique policy names',
    'reference_role must be DESTINATION, TEMPLATE, or null',
})


def _safe_literal(error: Exception, fallback: str) -> str:
    args = error.args
    message = args[0] if len(args) == 1 and type(args[0]) is str else None
    return message if message in _SAFE_VALIDATION_MESSAGES else fallback


def safe_validation_message(error, fallback):
    args = error.args
    message = args[0] if len(args) == 1 and type(args[0]) is str else None
    return message if type(error) in {ValueError, ValidationError} and message in _SAFE_VALIDATION_MESSAGES else fallback


def map_application_error(error: Exception) -> tuple[int, str, str]:
    """Map typed application/storage errors to (status_code, error_code, safe_message).

    Matches subclasses before base classes so specialized errors (e.g.
    SourceLimitError, SourceDecodeError) are never swallowed by ValidationError.
    """
    if isinstance(error, (SourceLimitError, ArtifactSizeLimitError)):
        return 413, 'resource_limit', _safe_literal(error, 'Source exceeds the configured size limit.')
    if isinstance(error, SourceDecodeError):
        return 400, 'invalid_input', 'Configuration file is not valid UTF-8.'
    if isinstance(error, SourceCacheExpired):
        return 410, 'source_expired', _safe_literal(error, 'Cached source expired; please re-send configuration.')
    if isinstance(error, AccessDeniedError):
        return 403, 'access_denied', _safe_literal(error, 'Access denied.')
    if isinstance(error, NotFoundError):
        return 404, 'not_found', _safe_literal(error, 'Requested resource was not found.')
    if isinstance(error, ConflictError):
        return 409, 'conflict', _safe_literal(error, 'Request conflicts with current state.')
    if isinstance(error, ArtifactStorageBusyError):
        return 429, 'resource_busy', 'Export storage is busy. Please retry.'
    if isinstance(error, ValidationError):
        return 400, 'invalid_input', _safe_literal(error, 'Invalid request')
    if isinstance(error, ExternalServiceError):
        return 502, 'external_service_error', 'External service request failed.'
    return 500, 'internal_error', 'Request processing failed'
