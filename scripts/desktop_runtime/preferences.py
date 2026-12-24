"""User preference persistence for desktop file dialogs."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any


def _desktop_prefs_path() -> Path:
    """Return the local JSON path used to persist desktop user preferences."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    else:
        base = Path.home() / ".config"
    return base / "FirewallMigrationTool" / "desktop_prefs.json"


def _load_pref_dir(key: str, path: Path | None = None) -> str:
    """Load a persisted directory path if it still exists on disk, else return empty string."""
    target = path or _desktop_prefs_path()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return ""
    if not isinstance(raw, dict):
        return ""
    directory = raw.get(key)
    if not isinstance(directory, str) or not directory.strip():
        return ""
    try:
        if Path(directory).is_dir():
            return directory
    except OSError:
        return ""
    return ""


def _save_pref_dir(key: str, directory: str, path: Path | None = None) -> None:
    """Persist a directory preference cleanly to local storage."""
    if not directory:
        return
    target = path or _desktop_prefs_path()
    existing: dict[str, Any] = {}
    try:
        loaded = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            existing = loaded
    except (OSError, ValueError, TypeError):
        pass
    existing[key] = directory
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    except OSError:
        pass


def _load_last_upload_dir(path: Path | None = None) -> str:
    """Load the persisted upload folder if it still exists on disk, else return empty string."""
    return _load_pref_dir("last_upload_dir", path)


def _save_last_upload_dir(directory: str, path: Path | None = None) -> None:
    """Persist the last opened upload folder cleanly to local storage."""
    _save_pref_dir("last_upload_dir", directory, path)


def _load_last_save_dir(path: Path | None = None) -> str:
    """Load the persisted export folder, falling back to native Downloads if unset."""
    saved = _load_pref_dir("last_save_dir", path)
    if saved:
        return saved
    try:
        from fwmigrate.web_support.desktop_downloads import get_downloads_dir

        return str(get_downloads_dir())
    except Exception:
        return ""


def _save_last_save_dir(directory: str, path: Path | None = None) -> None:
    """Persist the last saved export folder cleanly to local storage."""
    _save_pref_dir("last_save_dir", directory, path)
