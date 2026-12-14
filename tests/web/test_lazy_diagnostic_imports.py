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
