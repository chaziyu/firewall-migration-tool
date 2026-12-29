"""Shared offline intake limits; transport limits are independent."""
MIB = 1024**2
GIB = 1024**3
DEFAULT_CONFIG_MIB = 500
SNAPSHOT_MAX_BYTES = 25_000_000
CHECKPOINT_ARCHIVE_BYTES = 512 * MIB
FMC_ARCHIVE_BYTES = 4 * GIB

DEFAULT_TSF_MIB = 500
BROWSER_TSF_EXTRACT_BYTES = 512 * MIB
BROWSER_TSF_FILE_BYTES = 64 * MIB
BROWSER_TSF_SCAN_BYTES = 2 * GIB
BROWSER_TSF_MAX_MEMBERS = 50_000


def offline_intake_defaults():
    """Defaults available before runtime readiness; the API confirms actual access."""
    return {
        "offlineBackupEnabled": True,
        "tsfEnabled": True,
        "maxUploadMb": DEFAULT_CONFIG_MIB,
        "tsfMaxZipMb": DEFAULT_TSF_MIB,
        "checkpointBackupMaxBytes": min(CHECKPOINT_ARCHIVE_BYTES, DEFAULT_CONFIG_MIB * MIB),
        "fmcBackupMaxBytes": FMC_ARCHIVE_BYTES,
    }
