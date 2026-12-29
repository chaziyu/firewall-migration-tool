"""Run isolated synthetic FortiGate scaling measurements."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

_CASES = (
    *(("repeated", size, "auto") for size in (1000, 2000, 4000, 8000, 16000)),
    *(("mixed-scale", size, "auto") for size in (1000, 2000)),
    *(("nested", size, "auto") for size in (1000, 2000)),
    ("multi-vdom", 1000, "auto"),
    ("repeated", 1000, "off"),
    ("repeated", 4000, "off"),
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=5)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("samples must be positive")
    results = []
    for shape, size, mode in _CASES:
        env = dict(os.environ, FWMIGRATE_NATIVE_MODE=mode, PYTHONHASHSEED="0")
        command = [
            sys.executable, "-m", "scripts.benchmarks.benchmark_fortigate_extraction",
            "--shape", shape, "--count", str(size), "--samples", str(args.samples),
        ]
        if size == 1000 and mode == "auto":
            command.append("--instrument")
        completed = subprocess.run(command, env=env, check=True, capture_output=True, text=True)
        result = json.loads(completed.stdout)
        result.pop("pid", None)
        results.append(result)
        args.output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(f"Completed {shape} {size} {mode}", flush=True)


if __name__ == "__main__":
    main()
