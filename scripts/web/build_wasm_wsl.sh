#!/usr/bin/env bash
# Invoked only when a source-matched wheel set cannot be obtained.
set -euo pipefail
out_dir="$1"
cache="${XDG_CACHE_HOME:-$HOME/.cache}/fwmigrate/wasm-build"
mkdir -p "$cache"
if [[ ! -x "$cache/venv/bin/python" ]]; then
    if command -v uv >/dev/null 2>&1; then
        uv venv "$cache/venv" --python 3.14 --seed
    elif command -v python3.14 >/dev/null 2>&1; then
        python3.14 -m venv "$cache/venv"
    else
        echo "WSL needs uv or Python 3.14 with venv support. Install either inside Linux." >&2
        exit 1
    fi
fi
export PATH="$cache/venv/bin:$PATH"
unset PYODIDE_ROOT
if ! python -m pip --version >/dev/null 2>&1; then
    if command -v uv >/dev/null 2>&1; then
        uv pip install --python "$cache/venv/bin/python" pip
    else
        python -m ensurepip --upgrade
    fi
fi
pin=$(python -c 'from scripts.build.build_wasm_exts import PYODIDE_BUILD_VERSION; print(PYODIDE_BUILD_VERSION)')
if ! python -c 'import sys; from importlib.metadata import version; assert version("pyodide-build") == sys.argv[1]' "$pin" 2>/dev/null; then
    python -m pip install "pyodide-build==$pin"
fi
python -m scripts.build.build_wasm_exts --split --reuse-existing --out-dir "$out_dir"
