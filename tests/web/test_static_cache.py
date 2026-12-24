from fwmigrate.web_support.static_cache import static_cache_control


def test_only_content_hashed_asset_basenames_are_immutable() -> None:
    assert static_cache_control("/assets/app-deadbeef.js") == "public, max-age=31536000, immutable"
    assert static_cache_control(r"assets\AppShell-A1b2C3d4.css") == "public, max-age=31536000, immutable"
    assert static_cache_control("/assets/app.js") == "no-cache"
    assert static_cache_control("/fonts/dm-sans.ttf") == "no-cache"
    assert static_cache_control("/assets/release-2026.12.js") == "no-cache"
