from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def test_app_factory_defers_diagnostic_and_simulator_engines() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    code = (
        "import sys; "
        "from fwmigrate.web import create_app; "
        "create_app(); "
        "assert 'fwmigrate.analysis.maintenance.checklist' not in sys.modules; "
        "assert 'fwmigrate.analysis.configuration.diff' not in sys.modules; "
        "assert 'fwmigrate.application.diagnostics' not in sys.modules; "
        "assert 'fwmigrate.application.simulators' not in sys.modules"
    )
    subprocess.run([sys.executable, "-c", code], cwd=repo_root, check=True)


def test_sanitizer_loads_on_concurrent_first_use() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    code = r"""
import io
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from fwmigrate.web import create_app

app = create_app({"TESTING": True, "WEB_MODE": "local"})
assert "fwmigrate.application.sanitizer" not in sys.modules
assert "fwmigrate.sanitization.config_anonymizer" not in sys.modules
ready = Barrier(2)

def sanitize(index):
    client = app.test_client()
    raw = f"config system global\n set hostname demo{index}\nend\n".encode()
    ready.wait(timeout=15)
    response = client.post("/api/source/sanitize", data={
        "file": (io.BytesIO(raw), "demo.conf"), "source_vendor": "fortigate",
    })
    assert response.status_code == 200
    assert f"demo{index}" in response.get_json()["sanitized_text"]

with ThreadPoolExecutor(max_workers=2) as pool:
    list(pool.map(sanitize, range(2)))
"""
    subprocess.run([sys.executable, "-c", code], cwd=repo_root, check=True, timeout=60)
