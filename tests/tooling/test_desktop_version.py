from pathlib import Path
import tomllib

import pytest

pytestmark = pytest.mark.packaging

from scripts.desktop_version import ROOT, verify_versions, version_parts, write_header
from scripts.release.check_version import verify_release_version


def test_generated_version_is_shared_by_launcher_and_resources(tmp_path: Path):
    write_header(tmp_path, "12.3.456")
    header = (tmp_path / "desktop_version.h").read_text()
    assert '#define FWMIGRATE_VERSION_STRING "12.3.456"' in header
    assert "#define FWMIGRATE_VERSION_NUMERIC 12,3,456,0" in header
    for build in ("scripts/build/desktop-pipeline.cmd",):
        script = (ROOT / build).read_text()
        assert script.index("desktop_version.py --generate") < script.index("rc.exe /nologo")
        assert script.index("desktop_version.py --verify") < script.index('"%ISCC%" /DAppVersion=%APP_VERSION%')


def test_release_installer_filename_and_tag_match_project_version(tmp_path: Path):
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    installer = tmp_path / f"FirewallMigrationTool-Setup-{version}.exe"
    installer.write_bytes(b"setup")
    assert verify_release_version(f"v{version}", installer) == version
    with pytest.raises(ValueError, match="Release tag must"):
        verify_release_version("v0.0.0", installer)
    with pytest.raises(ValueError, match="Expected non-empty installer"):
        verify_release_version(f"v{version}", tmp_path / "wrong.exe")


@pytest.mark.parametrize("invalid", ["", "1.2", "v1.2.3", "1.2.3-beta", "01.2.3", "1.2.65536"])
def test_reject_unrepresentable_version(invalid):
    with pytest.raises(ValueError):
        version_parts(invalid)


def test_reject_0020_regression_even_when_strings_match():
    actual = {"FileVersion": "0.0.20", "ProductVersion": "0.0.20",
              "fixed FileVersion": "0.0.19.0", "fixed ProductVersion": "0.0.19.0"}
    with pytest.raises(ValueError, match="fixed FileVersion"):
        verify_versions(actual, "0.0.20")
    actual["fixed FileVersion"] = "0.0.20.0"
    with pytest.raises(ValueError, match="fixed ProductVersion"):
        verify_versions(actual, "0.0.20")
    actual["fixed ProductVersion"] = "0.0.20.0"
    verify_versions(actual, "0.0.20")
    for field in actual:
        with pytest.raises(ValueError):
            verify_versions({**actual, field: "0.0.19"}, "0.0.20")
