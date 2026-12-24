"""Download and verify the latest Windows installer."""

import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fwmigrate.web_support import update_service as updater  # noqa: E402
from fwmigrate.web_support.desktop_downloads import get_downloads_dir  # noqa: E402


def main() -> None:
    release = updater.check_for_updates(timeout=15)
    if not release["checked"]:
        raise RuntimeError(release.get("error") or "Unable to check for the latest release.")

    installer = release.get("installer_asset")
    checksums = release.get("sums_asset")
    filename = f"FirewallMigrationTool-Setup-{release['latest_version']}.exe"
    if not installer or installer["name"] != filename or not installer["url"]:
        raise RuntimeError(f"The latest release is missing {filename}.")
    if not checksums or not checksums["url"]:
        raise RuntimeError("The latest release is missing its SHA-256 manifest.")

    manifest = updater._download_bytes(checksums["url"], timeout=15).decode("utf-8-sig")
    destination = get_downloads_dir() / filename
    print(f"Downloading {filename}...", flush=True)
    with TemporaryDirectory(dir=destination.parent) as temp_dir:
        partial = Path(temp_dir) / filename
        size, digest, prefix = updater._download_asset(installer["url"], partial, workers=8)
        if size < 1024 or prefix != b"MZ":
            raise RuntimeError("The download is not a valid Windows executable.")
        if not updater._verify_sha256_digest(digest, filename, manifest):
            raise RuntimeError("Installer SHA-256 verification failed.")
        partial.replace(destination)

    print(f"Saved {destination} ({size:,} bytes)")
    print(f"SHA-256: {digest}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError) as exc:
        raise SystemExit(f"Download failed: {exc}") from None
