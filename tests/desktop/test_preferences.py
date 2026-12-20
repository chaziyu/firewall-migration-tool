from scripts.desktop_runtime.preferences import (
    _load_last_save_dir,
    _load_last_upload_dir,
    _save_last_save_dir,
    _save_last_upload_dir,
)


def test_upload_and_export_preferences_are_independent(tmp_path):
    prefs = tmp_path / "settings" / "desktop.json"
    uploads, exports = tmp_path / "uploads", tmp_path / "exports"
    uploads.mkdir()
    exports.mkdir()
    assert _load_last_upload_dir(prefs) == ""
    _save_last_upload_dir(str(uploads), prefs)
    _save_last_save_dir(str(exports), prefs)
    assert _load_last_upload_dir(prefs) == str(uploads)
    assert _load_last_save_dir(prefs) == str(exports)
    uploads.rmdir()
    assert _load_last_upload_dir(prefs) == ""
    assert _load_last_save_dir(prefs) == str(exports)


def test_invalid_preferences_do_not_break_loading(tmp_path):
    prefs = tmp_path / "desktop.json"
    prefs.write_text("{invalid", encoding="utf-8")
    assert _load_last_upload_dir(prefs) == ""
    assert isinstance(_load_last_save_dir(prefs), str)
