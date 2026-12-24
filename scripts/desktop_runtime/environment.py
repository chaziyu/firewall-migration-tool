"""Environment configuration and bundled asset path resolution for the desktop runtime."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def _resolve_frontend_dist() -> Path:
    """Return the built frontend directory for frozen, Nuitka, and source runs."""
    env_dist = os.environ.get("FWMIGRATE_FRONTEND_DIST_DIR", "").strip()
    if env_dist:
        env_path = Path(env_dist)
        if env_path.is_dir():
            return env_path
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        meipass_dist = Path(sys._MEIPASS) / "frontend_dist"
        if meipass_dist.is_dir():
            return meipass_dist
    if "__compiled__" in globals() or getattr(sys, "frozen", False):
        exe_parent = Path(sys.executable).resolve().parent
        for candidate in (exe_parent / "frontend_dist", exe_parent.parent / "frontend_dist"):
            if candidate.is_dir():
                return candidate
        return Path(__file__).resolve().parent.parent / "frontend_dist"
    return Path(__file__).resolve().parent.parent.parent / "src" / "frontend" / "dist"


def _configure_environment() -> None:
    """Configure local-only mode and bundled frontend path before creating the Flask app."""
    os.environ.setdefault("FWMIGRATE_WEB_MODE", "local")
    os.environ["FWMIGRATE_FRONTEND_DIST_DIR"] = str(_resolve_frontend_dist())
