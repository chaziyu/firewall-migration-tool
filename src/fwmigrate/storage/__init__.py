"""Shared temporary storage lifecycle and guarded cleanup utilities."""

from .cleanup import (
    OwnerLock,
    RecoveryReport,
    is_contained_in,
    is_reparse_point_or_symlink,
    recover_orphaned_entries,
    safe_delete_path,
    try_acquire_owner_lock,
)
from .temporary import (
    DEFAULT_TEMP_ROOT,
    VALID_CATEGORIES,
    CandidateSession,
    TaskScope,
    TemporaryResource,
    TemporaryStorage,
    is_valid_temp_id,
)

__all__ = [
    "CandidateSession",
    "DEFAULT_TEMP_ROOT",
    "OwnerLock",
    "RecoveryReport",
    "TaskScope",
    "TemporaryResource",
    "TemporaryStorage",
    "VALID_CATEGORIES",
    "is_contained_in",
    "is_reparse_point_or_symlink",
    "is_valid_temp_id",
    "recover_orphaned_entries",
    "safe_delete_path",
    "try_acquire_owner_lock",
]
