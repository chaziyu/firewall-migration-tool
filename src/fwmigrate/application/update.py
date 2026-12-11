"""Application operations for checking and installing desktop updates."""

from __future__ import annotations


_SAFE_UPDATE_PREFIXES = (
    "Already on the latest version", "Unable to reach the update service", "Update service returned HTTP",
    "Running from unpacked source without git", "No Windows executable asset found",
    "Downloaded executable is invalid or corrupted", "Release is missing required SHA256SUMS.txt",
    "SHA-256 checksum verification failed", "Update executable failed Authenticode signature check",
    "Local directory is not a git repository", "git pull failed", "Refusing to download update from untrusted host",
    "An update is already being staged", "A previous update attempt could not be recovered safely",
)


def safe_update_error(exc: Exception) -> str:
    message = str(exc).strip()
    return message if any(message.startswith(prefix) for prefix in _SAFE_UPDATE_PREFIXES) else "Update installation failed."


class UpdateApplicationService:
    def check(self, *, is_local: bool) -> dict:
        from fwmigrate.web_support.update_service import check_for_updates

        return check_for_updates(is_loopback=is_local)

    def install(self, *, is_local: bool) -> dict:
        if not is_local:
            raise ValueError("Self-update is only allowed from local desktop or source sessions.")
        from fwmigrate.web_support.update_service import download_and_trigger_install

        return download_and_trigger_install()
