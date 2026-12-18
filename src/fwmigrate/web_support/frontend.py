"""Static React frontend routes.

Presentation serving stays separate from API orchestration so web.py remains the
composition root rather than owning frontend file-serving details.
"""

from __future__ import annotations

import os

from flask import jsonify, send_from_directory

from fwmigrate.web_support.static_cache import static_cache_control


def _send_frontend_file(directory: str, filename: str):
    cache_control = static_cache_control(filename)
    max_age = 31536000 if "immutable" in cache_control else 0
    response = send_from_directory(directory, filename, max_age=max_age)
    response.headers["Cache-Control"] = cache_control
    return response


def register_frontend_routes(app) -> None:
    @app.route("/")
    def index():
        frontend_index = os.path.join(app.config["FRONTEND_DIST_DIR"], "index.html")
        if os.path.isfile(frontend_index):
            return send_from_directory(app.config["FRONTEND_DIST_DIR"], "index.html")
        return jsonify({"error": "Frontend build is unavailable"}), 503

    @app.route("/assets/<path:filename>")
    def frontend_asset(filename):
        return _send_frontend_file(os.path.join(app.config["FRONTEND_DIST_DIR"], "assets"), filename)

    @app.route("/fonts/<path:filename>")
    def frontend_font(filename):
        return _send_frontend_file(os.path.join(app.config["FRONTEND_DIST_DIR"], "fonts"), filename)

    @app.route("/favicon.svg")
    def frontend_favicon():
        return send_from_directory(app.config["FRONTEND_DIST_DIR"], "favicon.svg")

    @app.route("/favicon.ico")
    def favicon():
        return frontend_favicon()

    @app.route("/theme-init.js")
    def frontend_theme_init():
        return _send_frontend_file(app.config["FRONTEND_DIST_DIR"], "theme-init.js")
