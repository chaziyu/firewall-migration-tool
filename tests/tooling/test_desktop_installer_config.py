from pathlib import Path
import re

import pytest

pytestmark = pytest.mark.packaging

from scripts.release.generate_checksums import generate_checksums


INSTALLER_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "installer" / "FirewallMigrationTool.iss"


def test_manual_installer_uses_restart_manager_close_behavior() -> None:
    source = INSTALLER_SCRIPT.read_text(encoding="utf-8")

    assert re.search(r"(?m)^CloseApplications=yes\s*$", source)
    assert not re.search(r"(?mi)^CloseApplications=force\s*$", source)


def test_installer_keeps_stable_app_id_and_isolates_acceptance_build() -> None:
    source = INSTALLER_SCRIPT.read_text(encoding="utf-8")

    assert re.search(r'(?m)^\s*#define AppId "\{\{8F6A2E54-9C1D-4E7A-B3C2-5A4D7E9F1B02\}"\s*$', source)
    assert re.search(r'(?m)^\s*#define AppId "\{\{2D73103D-8AB9-4D7A-95E4-2FE3C069A8F1\}"\s*$', source)
    assert "OutputBaseFilename=FirewallMigrationTool-Acceptance-Setup-{#AppVersion}" in source
    assert "Firewall Migration Tool Acceptance" in source


def test_native_source_manifests_reference_existing_files() -> None:
    root = INSTALLER_SCRIPT.parents[2]
    for manifest in ("native_launcher_sources.rsp", "native_updater_sources.rsp"):
        for line in (root / "scripts/build" / manifest).read_text(encoding="utf-8").splitlines():
            source = line.strip('"').replace("\\", "/")
            assert (root / source).is_file(), f"Missing native source listed by {manifest}: {source}"


def test_checksum_generation_fails_closed_and_hashes_final_installer(tmp_path: Path) -> None:
    (tmp_path / "FirewallMigrationTool-Setup-1.2.3.exe").write_bytes(b"installer")
    manifest = generate_checksums(tmp_path, "FirewallMigrationTool-Setup-*.exe", "SHA256SUMS.txt")
    line = manifest.read_text(encoding="utf-8").strip()
    assert line.endswith("  FirewallMigrationTool-Setup-1.2.3.exe")
    assert len(line.split("  ", 1)[0]) == 64
    with pytest.raises(FileNotFoundError):
        generate_checksums(tmp_path, "missing-*.exe", "empty.txt")


def test_installer_pascal_character_literals_do_not_start_preprocessor_lines() -> None:
    source = INSTALLER_SCRIPT.read_text(encoding="utf-8")
    assert not re.search(r"(?m)^[ \t]*#\d", source)
