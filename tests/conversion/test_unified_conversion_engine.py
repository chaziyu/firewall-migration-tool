"""Architectural and contract tests for the unified offline conversion engine."""

from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import patch

from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.cache import ConversionCache
from fwmigrate.conversion.contracts import (
    ConversionCapability,
    ConversionItem,
    ConversionItemStatus,
    ConversionStatus,
    PairConversionOutcome,
)
from fwmigrate.conversion.dependencies import (
    affected_families_for_changes,
    build_scope_summary,
)
from fwmigrate.conversion.engine import ConversionEngine
from fwmigrate.conversion.registry import conversion_pairs
from fwmigrate.source_reporting import source_reporters
from fwmigrate.web import create_app

ROOT = Path(__file__).resolve().parents[2]
ALL_SIX_PAIRS = {
    "fortigate_to_palo_alto",
    "palo_alto_to_fortigate",
    "cisco_asa_to_fortigate",
    "cisco_asa_to_palo_alto",
    "checkpoint_to_fortigate",
    "checkpoint_to_palo_alto",
}


def _upload_preview(client, vendor: str, text: str, filename: str) -> dict:
    resp = client.post(
        "/api/preview",
        data={"source_vendor": vendor, "file": (io.BytesIO(text.encode("utf-8")), filename)},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200, resp.get_data(as_text=True)
    return resp.get_json()


def test_unified_pairs_endpoint_lists_all_six_pairs():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    resp = client.get("/api/conversion/pairs")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["success"] is True
    pair_ids = {p["pair_id"] for p in data["pairs"]}
    assert pair_ids == ALL_SIX_PAIRS
    for p in data["pairs"]:
        assert p["export_available"] is True
        assert p["deployment_available"] is False
        assert "capabilities" in p and len(p["capabilities"]) > 0

    filtered = client.get("/api/conversion/pairs?source_vendor=fortigate").get_json()["pairs"]
    assert {p["pair_id"] for p in filtered} == {"fortigate_to_palo_alto"}


def test_legacy_migration_routes_are_removed():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    legacy_paths = [
        ("GET", "/api/migration/pairs"),
        ("POST", "/api/migration/design/prepare"),
        ("POST", "/api/migration/design/generate"),
        ("POST", "/api/migration/bundle"),
        ("POST", "/api/migration/command-preview"),
        ("POST", "/api/migration/download"),
        ("POST", "/api/migration/palo_alto_to_fortigate/design/prepare"),
        ("POST", "/api/migration/cisco_asa_to_fortigate/design/prepare"),
        ("POST", "/api/migration/cisco_asa_to_palo_alto/design/prepare"),
        ("POST", "/api/migration/checkpoint_to_fortigate/design/prepare"),
        ("POST", "/api/migration/checkpoint_to_palo_alto/design/prepare"),
    ]
    for method, path in legacy_paths:
        resp = client.open(path, method=method, json={})
        assert resp.status_code in {404, 405}, f"Legacy route still active: {method} {path} -> {resp.status_code}"


def test_scope_filtering_and_reverse_dependencies():
    register_builtin_conversion_pairs()
    caps = (
        ConversionCapability("addresses", "addresses", "addr", scopes=frozenset({"full", "addresses", "objects"})),
        ConversionCapability("services", "services", "svc", required_mappings=("service_names",), scopes=frozenset({"full", "services", "objects"})),
        ConversionCapability("interfaces", "interfaces", "intf", required_mappings=("target_interface",), scopes=frozenset({"full"})),
        ConversionCapability("nat", "vips", "nat", dependencies=("addresses", "services", "interfaces"), scopes=frozenset({"full"})),
        ConversionCapability("policies", "policies", "pol", dependencies=("addresses", "services", "interfaces", "nat"), scopes=frozenset({"full"})),
    )

    class DummySource:
        addresses = [1, 2, 3]
        services = [1, 2]
        interfaces = [1, 2, 3, 4]
        vips = [1]
        policies = [1, 2, 3, 4, 5]

    active, outside = build_scope_summary(DummySource(), caps, "addresses")
    assert [c.family for c in active] == ["addresses"]
    assert outside == {"services": 2, "interfaces": 4, "nat": 1, "policies": 5}

    # Changing a service mapping affects services -> nat -> policies, NOT addresses or interfaces.
    dirty = affected_families_for_changes(caps, ["service_names"])
    assert dirty == frozenset({"services", "nat", "policies"})
    assert "addresses" not in dirty
    assert "interfaces" not in dirty


def test_fortigate_to_panos_unified_api_cache_and_export_lifecycle():
    fg_text = (ROOT / "tests/fixtures/fortigate/palo_alto_mvp.conf").read_text(encoding="utf-8")
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()

    reporter_cls = type(source_reporters.get("fortigate"))
    parse_calls = 0
    orig_analyze = reporter_cls.analyze_source

    def wrapped_analyze(self, *args, **kwargs):
        nonlocal parse_calls
        parse_calls += 1
        return orig_analyze(self, *args, **kwargs)

    with patch.object(reporter_cls, "analyze_source", wrapped_analyze):
        preview = _upload_preview(client, "fortigate", fg_text, "palo_alto_mvp.conf")
        assert parse_calls == 1

        # Start conversion using cached source analysis (zero additional parsing).
        start_resp = client.post(
            "/api/conversion",
            json={
                "source_id": preview.get("evidence_id"),
                "source_digest": preview["source_digest"],
                "pair": "fortigate_to_palo_alto",
                "scope": "addresses",
            },
        )
        assert start_resp.status_code == 201, start_resp.get_data(as_text=True)
        r1 = start_resp.get_json()
        assert parse_calls == 1
        assert r1["revision"] == 1
        assert r1["pair"] == "fortigate_to_palo_alto"
        assert r1["scope"] == "addresses"
        assert r1["summary"]["outside_scope_counts"]  # non-address families ignored & counted

        conv_id = r1["conversion_id"]

        # GET result does zero parsing and zero semantic conversion.
        engine = app.extensions["conversion_engine"]
        adapter = conversion_pairs.get_pair("fortigate_to_palo_alto").load_adapter()
        with patch.object(adapter, "convert", side_effect=AssertionError("Must not reconvert on GET result")):
            get_resp = client.get(f"/api/conversion/{conv_id}/result")
            assert get_resp.status_code == 200
            assert get_resp.get_json()["revision"] == 1

        # Export binds to exact revision and does zero semantic conversion.
        with patch.object(adapter, "convert", side_effect=AssertionError("Must not reconvert on export")):
            exp_stale = client.get(f"/api/conversion/{conv_id}/export?revision=999&format=commands")
            assert exp_stale.status_code == 409

            exp_report = client.get(f"/api/conversion/{conv_id}/export?revision=1&format=report")
            assert exp_report.status_code == 200
            assert exp_report.mimetype == "application/json"

            if r1["output"]["export_available"]:
                exp_cmd = client.get(f"/api/conversion/{conv_id}/export?revision=1&format=commands")
                assert exp_cmd.status_code == 200

        # Identical second conversion hits L2/L3 cache (zero extra adapter invocations).
        with patch.object(adapter, "convert", side_effect=AssertionError("Identical request must hit cache")):
            start_dup = client.post(
                "/api/conversion",
                json={
                    "source_id": preview.get("evidence_id"),
                    "source_digest": preview["source_digest"],
                    "pair": "fortigate_to_palo_alto",
                    "scope": "addresses",
                },
            )
            assert start_dup.status_code == 201
            assert engine.cache.stats.l3_hits >= 1

        # Stale PATCH revision rejected with 409.
        stale_patch = client.patch(
            f"/api/conversion/{conv_id}",
            json={"revision": 99, "mappings": {"dummy": "val"}},
        )
        assert stale_patch.status_code == 409

        # Session isolation: a separate client cannot read or delete this session.
        other_client = app.test_client()
        assert other_client.get(f"/api/conversion/{conv_id}/result").status_code == 404
        assert other_client.delete(f"/api/conversion/{conv_id}").status_code == 404

        # DELETE cleans up the session.
        del_resp = client.delete(f"/api/conversion/{conv_id}")
        assert del_resp.status_code == 200
        assert client.get(f"/api/conversion/{conv_id}/result").status_code == 404


def test_palo_alto_to_fortigate_unified_api():
    pa_text = (ROOT / "tests/fixtures/palo_alto/fortigate_conversion.xml").read_text(encoding="utf-8")
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    preview = _upload_preview(client, "palo_alto", pa_text, "fortigate_conversion.xml")
    resp = client.post(
        "/api/conversion",
        json={
            "source_id": preview.get("evidence_id"),
            "source_digest": preview["source_digest"],
            "pair": "palo_alto_to_fortigate",
            "scope": "addresses",
        },
    )
    assert resp.status_code == 201, resp.get_data(as_text=True)
    data = resp.get_json()
    assert data["pair"] == "palo_alto_to_fortigate"
    assert data["revision"] == 1
    assert data["output"]["command_count"] >= 0


def test_cache_eviction_and_cleanup():
    cache = ConversionCache(max_sessions=2, max_scope_entries=2, max_unit_entries=2, ttl_seconds=60)
    cache.put_scope("s1", "v1")
    cache.put_scope("s2", "v2")
    cache.put_scope("s3", "v3")
    assert cache.get_scope("s1") is None
    assert cache.get_scope("s3") == "v3"
    assert cache.stats.evictions >= 1
    cache.clear_all()
    assert cache.session_count() == 0
