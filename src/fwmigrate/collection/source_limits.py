"""Shared offline intake limits; transport limits are independent."""
MIB = 1024**2
GIB = 1024**3
DEFAULT_CONFIG_MIB = 500
SNAPSHOT_MAX_BYTES = 25_000_000
REQUEST_OVERHEAD_BYTES = 5_000_000
CHECKPOINT_ARCHIVE_BYTES = 512 * MIB
FMC_ARCHIVE_BYTES = 4 * GIB

DEFAULT_TSF_MIB = 500
DEFAULT_MAX_CONCURRENT_TSF_JOBS = 1
DEFAULT_TSF_EXTRACT_BYTES = 5 * GIB
DEFAULT_TSF_FILE_BYTES = 200 * MIB
BROWSER_TSF_EXTRACT_BYTES = 512 * MIB
BROWSER_TSF_FILE_BYTES = 64 * MIB
BROWSER_TSF_SCAN_BYTES = 2 * GIB
BROWSER_TSF_MAX_MEMBERS = 50_000
BROWSER_TSF_METADATA_BYTES = 16 * MIB


def checkpoint_intake_bytes(max_source_bytes: int) -> int:
    """Return the effective Check Point backup intake limit."""
    return min(CHECKPOINT_ARCHIVE_BYTES, max(0, int(max_source_bytes)))


def local_request_body_limit(max_source_bytes: int) -> int:
    """Return the generic local HTTP request body limit including multipart overhead."""
    return max(max(0, int(max_source_bytes)), 2 * SNAPSHOT_MAX_BYTES) + REQUEST_OVERHEAD_BYTES


def offline_intake_defaults():
    """Defaults available before runtime readiness; the API confirms actual access."""
    return {
        "offlineBackupEnabled": True,
        "tsfEnabled": True,
        "maxUploadMb": DEFAULT_CONFIG_MIB,
        "tsfMaxZipMb": DEFAULT_TSF_MIB,
        "checkpointBackupMaxBytes": checkpoint_intake_bytes(DEFAULT_CONFIG_MIB * MIB),
        "fmcBackupMaxBytes": FMC_ARCHIVE_BYTES,
    }
