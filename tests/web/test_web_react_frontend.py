from pathlib import Path

from fwmigrate.web import create_app


def test_react_build_is_served(tmp_path: Path, monkeypatch):
    render_host = "firewall-migration-tool.onrender.com"
    monkeypatch.setenv("RENDER_EXTERNAL_HOSTNAME", render_host)
    dist = tmp_path / "dist"
    assets = dist / "assets"
    assets.mkdir(parents=True)
    (dist / "index.html").write_text('<div id="root"></div><script src="/assets/app.js"></script>', encoding="utf-8")
    (assets / "app.js").write_text("React app", encoding="utf-8")
    (assets / "app-deadbeef.js").write_text("Hashed React app", encoding="utf-8")
    fonts = dist / "fonts"
    fonts.mkdir()
    (fonts / "dm-sans.ttf").write_bytes(b"font data")
    (dist / "favicon.svg").write_text("<svg></svg>", encoding="utf-8")

    client = create_app({"TESTING": True, "FRONTEND_DIST_DIR": str(dist)}).test_client()

    assert b'<div id="root"></div>' in client.get("/").data
    assert client.get("/", headers={"Host": render_host}).status_code == 200
    assert "immutable" not in client.get("/").headers.get("Cache-Control", "")
    asset_resp = client.get("/assets/app.js")
    assert asset_resp.data == b"React app"
    assert asset_resp.headers.get("Cache-Control") == "no-cache"
    hashed_asset_resp = client.get("/assets/app-deadbeef.js")
    assert hashed_asset_resp.data == b"Hashed React app"
    assert hashed_asset_resp.headers.get("Cache-Control") == "public, max-age=31536000, immutable"
    font_resp = client.get("/fonts/dm-sans.ttf")
    assert font_resp.data == b"font data"
    assert font_resp.headers.get("Cache-Control") == "no-cache"
    assert client.get("/fonts/missing.ttf").status_code == 404
    assert client.get("/fonts/../index.html").status_code == 404
    assert client.get("/fonts/%2e%2e/index.html").status_code == 404
    assert client.get("/favicon.svg").data == b"<svg></svg>"
    assert client.get("/favicon.ico").status_code == 200
    assert client.get("/legacy").status_code == 404
    assert client.get("/static/app.js").status_code == 404


def test_frontend_dist_environment_override(tmp_path: Path, monkeypatch):
    dist = tmp_path / "web-frontend"
    dist.mkdir()
    (dist / "index.html").write_text("web frontend", encoding="utf-8")
    monkeypatch.setenv("FWMIGRATE_FRONTEND_DIST_DIR", str(dist))

    client = create_app({"TESTING": True}).test_client()

    assert b"web frontend" in client.get("/").data


def test_react_route_reports_missing_build(tmp_path: Path, monkeypatch):
    render_host = "firewall-migration-tool.onrender.com"
    monkeypatch.setenv("RENDER_EXTERNAL_HOSTNAME", render_host)
    client = create_app({"TESTING": True, "FRONTEND_DIST_DIR": str(tmp_path / "missing")}).test_client()

    response = client.get("/", headers={"Host": render_host})

    assert response.status_code == 503
    assert response.get_json() == {"error": "Frontend build is unavailable"}
