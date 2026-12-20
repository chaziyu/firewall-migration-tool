from fwmigrate.web_support.static_cache import static_cache_control


def test_only_content_hashed_asset_basenames_are_immutable() -> None:
    assert static_cache_control("/assets/app-deadbeef.js") == "public, max-age=31536000, immutable"
    assert static_cache_control(r"assets\AppShell-A1b2C3d4.css") == "public, max-age=31536000, immutable"
    assert static_cache_control("/assets/app.js") == "no-cache"
    assert static_cache_control("/fonts/dm-sans.ttf") == "no-cache"
    assert static_cache_control("/assets/release-2026.12.js") == "no-cache"


def test_theme_init_script_is_served_with_no_cache(tmp_path) -> None:
    from fwmigrate.web import create_app

    (tmp_path / "theme-init.js").write_text("window.__theme = 'light';\n", encoding="utf-8")
    client = create_app({"TESTING": True, "FRONTEND_DIST_DIR": str(tmp_path)}).test_client()
    response = client.get("/theme-init.js")
    assert response.status_code == 200
    assert response.headers.get("Cache-Control") == "no-cache"
    assert b"window.__theme" in response.data
