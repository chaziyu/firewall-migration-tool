"""Read-only public reference endpoints (no customer configuration input)."""

from __future__ import annotations

from flask import Flask, jsonify, request


def register_reference_routes(app: Flask) -> None:
    """Register read-only reference advisory endpoints."""

    @app.route("/api/reference/cves", methods=["GET"])
    def reference_cves():
        from fwmigrate.infrastructure.cache.cve_cache import get_cve_reference_dataset

        raw_refresh = str(request.args.get("refresh", "")).strip().lower()
        force_refresh = raw_refresh in {"1", "true", "yes"}
        fetcher = app.config.get("CVE_REFERENCE_FETCHER")
        payload = get_cve_reference_dataset(
            force_refresh=force_refresh,
            fetcher=fetcher,
        )
        return jsonify(payload), 200


__all__ = ["register_reference_routes"]
