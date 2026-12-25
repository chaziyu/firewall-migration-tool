"""Lightweight repository validation shared by local and hosted CI."""
import json
from pathlib import Path
import tomllib

import yaml

ROOT = Path(__file__).resolve().parents[2]


def main():
    import runpy

    runpy.run_path(str(ROOT / 'scripts/build/generate_runtime_defaults.py'))['check']()
    tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    files = [
        ROOT / "src/frontend/package.json",
        ROOT / "src/frontend/tsconfig.json",
        *(ROOT / "src/fwmigrate").rglob("*.json"),
    ]
    for path in files:
        if path.is_file():
            json.loads(path.read_text(encoding="utf-8"))
    workflows = sorted((ROOT / ".github/workflows").glob("*.yml"))
    assert workflows, "No workflow files"
    for path in workflows:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(data, dict), f"Invalid workflow: {path}"
        assert isinstance(data.get("jobs"), dict) and data["jobs"], f"Missing jobs: {path}"
        assert "on" in data or True in data, f"Missing trigger: {path}"
    print(f"Validated TOML, {len(files)} JSON files and {len(workflows)} workflows.")


if __name__ == "__main__":
    main()
