from io import BytesIO
from types import SimpleNamespace
import tarfile
import zipfile

from scripts.diagnostics.inspect_fmc_backup import _container_inventory


def test_container_discovery_returns_formats_without_names_or_contents():
    data = BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        entry = tarfile.TarInfo("private-name.xml")
        entry.size = 6
        archive.addfile(entry, BytesIO(b"secret"))
    raw = data.getvalue()
    source = SimpleNamespace(extractfile=lambda _: BytesIO(raw))
    result = _container_inventory(source, SimpleNamespace(size=len(raw)), "tar_gzip")
    assert result == {"status": "METADATA_ONLY", "member_formats": {"xml": 1}}


def test_container_discovery_rejects_unsafe_zip_names():
    data = BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("../unsafe.xml", "synthetic")
    raw = data.getvalue()
    source = SimpleNamespace(extractfile=lambda _: BytesIO(raw))
    assert _container_inventory(source, SimpleNamespace(size=len(raw)), "zip")["status"] == "UNVERIFIED_CONTAINER"
