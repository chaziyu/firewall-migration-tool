"""Architectural & incremental-execution tests for the unified conversion engine."""

from __future__ import annotations

import io
from pathlib import Path
from unittest.mock import patch

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.cache import ConversionCache
from fwmigrate.conversion.contracts import (
    AssembledOutput,
    ConversionCapability,
    ConversionItem,
    ConversionItemStatus,
    ConversionMappingField,
    ConversionStatus,
    ResolvedRun,
    UnitContext,
    UnitResult,
)
from fwmigrate.conversion.engine import ConversionEngine, _apply_options_patch
from fwmigrate.conversion.registry import ConversionPairRegistry, PairRegistration, conversion_pairs
from fwmigrate.source_reporting import source_reporters
from fwmigrate.web import create_app

ROOT = Path(__file__).resolve().parents[2]


def test_mapping_projection_preserves_typed_values():
    for value in (False, 0, ["port1"]):
        resolved = ConversionMappingField.project(key="field", label="Field", value=value,
                                                  resolved=True, provenance="override")
        assert resolved.status == "resolved" and type(resolved.value) is type(value)
    assert ConversionMappingField.project(key="field", label="Field").status == "required"
    patched, changed = _apply_options_patch({"settings": {"value": False}}, {"settings": {"value": 0}})
    assert changed and type(patched["settings"]["value"]) is int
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


def test_all_six_pairs_have_executable_handlers():
    register_builtin_conversion_pairs()
    registered = {p.pair_id for p in conversion_pairs.list()}
    assert registered == ALL_SIX_PAIRS
    for reg in conversion_pairs.list():
        caps = reg.capabilities()
        assert callable(reg.load_provider().resolve_context)
        assert len(caps) > 0
        for cap in caps:
            assert callable(cap.handler), f"{reg.pair_id}.{cap.family} lacks an executable handler"


def test_unified_pairs_endpoint_and_legacy_routes_removed():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    data = client.get("/api/conversion/pairs").get_json()
    assert data["success"] is True
    assert {p["pair_id"] for p in data["pairs"]} == ALL_SIX_PAIRS
    for p in data["pairs"]:
        assert p["offline_only"] is True
        assert p["export_available"] is True

    for method, path in (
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
    ):
        resp = client.open(path, method=method, json={})
        assert resp.status_code in {404, 405}, f"Legacy route still active: {method} {path}"


def test_real_incremental_unit_caching_with_handler_counters():
    """Proves real L3 cache hits/misses via actual handler invocation counters."""
    calls: dict[str, int] = {"addresses": 0, "services": 0, "interfaces": 0, "policies": 0}
    finalize_calls = 0

    def h_addr(ctx: UnitContext) -> UnitResult:
        calls["addresses"] += 1
        val = ctx.options.get("address_prefix", "addr_")
        return UnitResult(
            family="addresses",
            items=(ConversionItem(key="a1", family="addresses", source_name="net1", target_name=f"{val}net1", status=ConversionItemStatus.CONVERTED),),
            commands=(f"set address {val}net1 ip-netmask 10.0.0.0/24",),
        )

    def h_svc(ctx: UnitContext) -> UnitResult:
        calls["services"] += 1
        val = ctx.options.get("service_names", {}).get("http", "http")
        return UnitResult(
            family="services",
            items=(ConversionItem(key="s1", family="services", source_name="http", target_name=val, status=ConversionItemStatus.CONVERTED),),
            commands=(f"set service {val} protocol tcp port 80",),
        )

    def h_intf(ctx: UnitContext) -> UnitResult:
        calls["interfaces"] += 1
        val = ctx.options.get("target_interface", "ethernet1/1")
        return UnitResult(
            family="interfaces",
            items=(ConversionItem(key="i1", family="interfaces", source_name="port1", target_name=val, status=ConversionItemStatus.CONVERTED),),
            commands=(f"set interface {val}",),
        )

    def h_pol(ctx: UnitContext) -> UnitResult:
        calls["policies"] += 1
        svc_name = ctx.dependency_results["services"].items[0].target_name
        addr_name = ctx.dependency_results["addresses"].items[0].target_name
        intf_name = ctx.dependency_results["interfaces"].items[0].target_name
        return UnitResult(
            family="policies",
            items=(ConversionItem(key="p1", family="policies", source_name="rule1", target_name="rule1", status=ConversionItemStatus.CONVERTED),),
            commands=(f"set rulebase security rule1 from {intf_name} source {addr_name} service {svc_name}",),
        )

    class SynthProvider:
        pair_id = "synth_pair"
        source_vendor = "fortigate"
        target_vendor = "palo_alto"
        target_version = "11.1"
        converter_version = "1"

        def capabilities(self):
            return (
                ConversionCapability("addresses", "addr", handler=h_addr, required_mappings=("address_prefix",), scopes=frozenset({"full", "addresses", "objects"})),
                ConversionCapability("services", "svc", handler=h_svc, required_mappings=("service_names",), scopes=frozenset({"full", "services", "objects"})),
                ConversionCapability("interfaces", "intf", handler=h_intf, required_mappings=("target_interface",), scopes=frozenset({"full"})),
                ConversionCapability("policies", "pol", handler=h_pol, dependencies=("addresses", "services", "interfaces"), scopes=frozenset({"full"})),
            )

        def resolve_context(self, ctx):
            return ResolvedRun(None)

        def finalize(self, unit_results, *, analysis, source_digest, scope, resolved):
            nonlocal finalize_calls
            finalize_calls += 1
            items = tuple(i for r in unit_results.values() for i in r.items)
            cmds = tuple(
                c
                for r in unit_results.values()
                for c in r.commands
            )
            return AssembledOutput(
                status=ConversionStatus.READY,
                commands=cmds,
                items=items,
                mappings=(),
                diagnostics=(),
                is_partial=False,
            )

    class DummySource:
        addresses = ["net1"]
        services = ["http"]
        interfaces = ["port1"]
        policies = ["rule1"]

    reg = ConversionPairRegistry()
    provider = SynthProvider()
    pr = PairRegistration(
        pair_id="synth_pair",
        source_vendor="fortigate",
        target_vendor="palo_alto",
        display_name="Synth",
        target_version="11.1",
        supported_formats=("set",),
        output_filename="out.set",
        provider_module=__name__,
        provider_class="object",
        _provider_box=[provider],
    )
    reg.register(pr)
    engine = ConversionEngine(registry=reg, cache=ConversionCache())
    entry = AnalysisResult(source_vendor="fortigate", source_digest="sha-synth-1", source_name="s.conf", analysis=DummySource())

    # 1. Initial scope='addresses': ONLY addresses runs!
    s1 = engine.convert(entry, pair_id="synth_pair", scope="addresses", session_id="sess1")
    assert calls == {"addresses": 1, "services": 0, "interfaces": 0, "policies": 0}
    assert s1.last_recomputed_families == ("addresses",)
    assert s1.last_reused_families == ()

    # 2. Scope expansion addresses -> full: REUSES cached addresses!
    s2 = engine.update(s1.conversion_id, expected_revision=1, entry=entry, scope="full", session_id="sess1")
    assert calls == {"addresses": 1, "services": 1, "interfaces": 1, "policies": 1}
    assert "addresses" in s2.last_reused_families
    assert set(s2.last_recomputed_families) == {"services", "interfaces", "policies"}

    # 3. Identical repeat convert: ZERO handler calls!
    s_dup = engine.convert(entry, pair_id="synth_pair", scope="full", session_id="sess1")
    assert calls == {"addresses": 1, "services": 1, "interfaces": 1, "policies": 1}
    assert set(s_dup.last_reused_families) == {"addresses", "services", "interfaces", "policies"}

    # 4. Single service mapping edit: ONLY services + dependent policies run!
    s3 = engine.update(
        s2.conversion_id,
        expected_revision=2,
        entry=entry,
        options={"service_names": {"http": "custom_http"}},
        session_id="sess1",
    )
    assert calls == {"addresses": 1, "services": 2, "interfaces": 1, "policies": 2}
    assert set(s3.last_recomputed_families) == {"services", "policies"}
    assert set(s3.last_reused_families) == {"addresses", "interfaces"}
    assert any("custom_http" in c for c in s3.output.commands)

    # 5. Unchanged update keeps the exact retained revision and units.
    same = engine.update(s3.conversion_id, expected_revision=3, entry=entry, session_id="sess1")
    assert same is s3
    assert "selected_keys" not in same.to_response()
    assert all("selectable" not in item for item in same.result["items"])

    # 6. Mapping removal (`None`): deletes mapping and recomputes only services + policies!
    s5 = engine.update(
        s3.conversion_id,
        expected_revision=3,
        entry=entry,
        options={"service_names": None},
        session_id="sess1",
    )
    assert "service_names" not in s5.options
    # Restored original input actually hits the cached L3 unit for services & policies!
    assert calls == {"addresses": 1, "services": 2, "interfaces": 1, "policies": 2}

    # 7. Clean rebuild with same final inputs matches incremental output SHA-256!
    calls_before_clean = dict(calls)
    clean_engine = ConversionEngine(registry=reg, cache=ConversionCache())
    s_clean = clean_engine.convert(entry, pair_id="synth_pair", scope="full", session_id="clean")
    assert s5.output.command_text == s_clean.output.command_text

    # 8. Export does ZERO handler and ZERO finalize calls!
    fin_before = finalize_calls
    calls_before_export = dict(calls)
    art = engine.export(s5.conversion_id, expected_revision=s5.revision, export_format="commands", session_id="sess1")
    assert finalize_calls == fin_before
    assert calls == calls_before_export
    assert calls_before_clean == {"addresses": 1, "services": 2, "interfaces": 1, "policies": 2}
    assert art.content

    from fwmigrate.application.errors import ValidationError
    import pytest
    tiny_cache = ConversionCache(max_bytes=1)
    tiny_engine = ConversionEngine(registry=reg, cache=tiny_cache)
    with pytest.raises(ValidationError, match="memory limit"):
        tiny_engine.convert(entry, pair_id="synth_pair", scope="addresses", session_id="tiny")
    assert tiny_cache.session_count() == 0
    assert tiny_cache.approx_bytes() <= 1024

    from fwmigrate.conversion.cache import _approx_size
    limited = ConversionEngine(registry=reg, cache=ConversionCache(max_bytes=_approx_size(s1) + 64))
    retained = limited.convert(entry, pair_id="synth_pair", scope="addresses", session_id="limited")
    with pytest.raises(ValidationError, match="memory limit"):
        limited.update(retained.conversion_id, expected_revision=1, entry=entry, scope="full", session_id="limited")
    assert limited.get_session(retained.conversion_id, session_id="limited") is retained


def test_fortigate_to_panos_real_handlers_and_api_lifecycle():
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

        # Scope=addresses runs only addresses handler and leaves other families untouched.
        resp1 = client.post(
            "/api/conversion",
            json={
                "source_id": preview["evidence_id"],
                "source_digest": preview["source_digest"],
                "pair": "fortigate_to_palo_alto",
                "scope": "addresses",
            },
        )
        assert resp1.status_code == 201, resp1.get_data(as_text=True)
        d1 = resp1.get_json()
        assert parse_calls == 1
        assert app.extensions["conversion_engine"].cache._sessions[d1["conversion_id"]].last_recomputed_families == ("addresses",)
        assert "outside_scope_counts" not in d1["summary"]

        conv_id = d1["conversion_id"]

        # Expanding scope to objects reuses cached addresses unit!
        resp2 = client.patch(f"/api/conversion/{conv_id}", json={"revision": 1, "scope": "objects"})
        assert resp2.status_code == 200, resp2.get_data(as_text=True)
        d2 = resp2.get_json()
        assert "addresses" in app.extensions["conversion_engine"].cache._sessions[d2["conversion_id"]].last_reused_families
        assert "services" in app.extensions["conversion_engine"].cache._sessions[d2["conversion_id"]].last_recomputed_families
        assert parse_calls == 1

        # Stale revision rejected (409) on PATCH and export.
        assert client.patch(f"/api/conversion/{conv_id}", json={"revision": 1, "scope": "full"}).status_code == 409
        assert client.get(f"/api/conversion/{conv_id}/export?revision=1&format=report").status_code == 409
        assert client.get(f"/api/conversion/{conv_id}/export?revision=2&format=report").status_code == 200

        # Session isolation.
        other = app.test_client()
        assert other.get(f"/api/conversion/{conv_id}/result").status_code == 404
        assert other.delete(f"/api/conversion/{conv_id}").status_code == 404

        assert client.delete(f"/api/conversion/{conv_id}").status_code == 200


def test_palo_alto_to_fortigate_real_handlers_scope_reuse():
    pa_text = (ROOT / "tests/fixtures/palo_alto/fortigate_conversion.xml").read_text(encoding="utf-8")
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    preview = _upload_preview(client, "palo_alto", pa_text, "fortigate_conversion.xml")

    r1 = client.post(
        "/api/conversion",
        json={
            "source_id": preview["evidence_id"],
            "source_digest": preview["source_digest"],
            "pair": "palo_alto_to_fortigate",
            "scope": "addresses",
        },
    )
    assert r1.status_code == 201, r1.get_data(as_text=True)
    d1 = r1.get_json()
    assert app.extensions["conversion_engine"].cache._sessions[d1["conversion_id"]].last_recomputed_families == ("addresses",)

    # Expanding to objects reuses addresses!
    r2 = client.patch(f"/api/conversion/{d1['conversion_id']}", json={"revision": 1, "scope": "objects"})
    assert r2.status_code == 200, r2.get_data(as_text=True)
    d2 = r2.get_json()
    assert "addresses" in app.extensions["conversion_engine"].cache._sessions[d2["conversion_id"]].last_reused_families
    assert "services" in app.extensions["conversion_engine"].cache._sessions[d2["conversion_id"]].last_recomputed_families


def test_cache_byte_and_entry_eviction():
    cache = ConversionCache(max_sessions=2, max_unit_entries=2, max_bytes=1024, ttl_seconds=60)
    cache.put_unit("u1", "a" * 100)
    cache.put_unit("u2", "b" * 100)
    cache.put_unit("u3", "c" * 100)
    assert cache.get_unit("u1") is None
    assert cache.get_unit("u3") == "c" * 100
    assert cache.stats.evictions >= 1
    cache.clear_all()
    assert cache.unit_count() == 0
    assert cache.session_count() == 0
