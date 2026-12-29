"""Cisco FTD offline snapshot ingestion and format detection."""

from .detector import (
    FMC_BUNDLE_FORMAT,
    detect_fmc_payload_format,
    detect_fmc_source_format,
    is_fmc_bundle_payload,
    is_fmc_snapshot_payload,
)
from .snapshot_reader import FMCSnapshotReadResult, read_fmc_snapshot

__all__ = [
    "FMC_BUNDLE_FORMAT",
    "FMCSnapshotReadResult",
    "detect_fmc_payload_format",
    "detect_fmc_source_format",
    "is_fmc_bundle_payload",
    "is_fmc_snapshot_payload",
    "read_fmc_snapshot",
]
