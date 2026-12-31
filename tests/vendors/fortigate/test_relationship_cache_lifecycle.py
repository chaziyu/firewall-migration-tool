from concurrent.futures import ThreadPoolExecutor
import gc
import time
import weakref
from threading import Event, Lock

from fwmigrate.infrastructure.cache.analysis_cache import AnalysisCache
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
from fwmigrate.vendors.fortigate.relationships import dependencies
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress
from fwmigrate.vendors.fortigate.relationships.address_bindings import build_address_binding_index
from fwmigrate.vendors.fortigate.policy_lookup import PolicyLookupCache
from tests.support.fortigate import build_relationship_context


def _config(name: str) -> FortiGateConfig:
    return FortiGateConfig(firewall={"firewall_policies": [FGFirewallPolicy(policy_id=1, name=name, vdom="root")]})


def test_relationship_context_cache_is_keyed_by_analysis_revision_and_evicts():
    cache = AnalysisCache(max_entries=4, max_bytes=5_000_000)
    first = _config("first")
    second = _config("second")
    cache.get_or_load("fortigate", "revision-a", lambda: first)
    cache.get_or_load("fortigate", "revision-b", lambda: second)

    first_context = build_relationship_context(
        first, derived_cache=cache, cache_key=("fortigate", "revision-a"),
    )
    assert build_relationship_context(
        first, derived_cache=cache, cache_key=("fortigate", "revision-a"),
    ) is first_context
    second_context = build_relationship_context(
        second, derived_cache=cache, cache_key=("fortigate", "revision-b"),
    )
    assert second_context is not first_context

    assert cache.evict("fortigate", "revision-a")
    rebuilt = build_relationship_context(
        first, derived_cache=cache, cache_key=("fortigate", "revision-a"),
    )
    assert rebuilt is not first_context


def test_context_concurrent_builds_share_one_cached_result(monkeypatch):
    cache = AnalysisCache(max_entries=4, max_bytes=5_000_000)
    config = _config("concurrent")
    cache.get_or_load("fortigate", "concurrent-revision", lambda: config)
    original_builder = dependencies.iter_reference_occurrences
    entered = Event()
    release = Event()
    second_started = Event()
    calls = 0
    calls_lock = Lock()

    def slow_index_builder(source, **kwargs):
        nonlocal calls
        with calls_lock:
            calls += 1
        entered.set()
        assert release.wait(2)
        return original_builder(source, **kwargs)

    monkeypatch.setattr(dependencies, "iter_reference_occurrences", slow_index_builder)

    def build_context():
        return build_relationship_context(
            config,
            derived_cache=cache,
            cache_key=("fortigate", "concurrent-revision"),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        first_future = pool.submit(build_context)
        assert entered.wait(2)
        second_future = pool.submit(lambda: (second_started.set(), build_context())[1])
        assert second_started.wait(2)
        deadline = time.monotonic() + 2
        while cache.stats()["singleflight_waits"] == 0 and time.monotonic() < deadline:
            time.sleep(0.001)
        release.set()
        first_context = first_future.result(timeout=3)
        second_context = second_future.result(timeout=3)

    assert first_context is second_context
    assert calls == 1
    assert cache.stats()["singleflight_waits"] >= 1


def test_cached_relationship_context_and_address_index_release_with_config():
    cache = AnalysisCache(max_entries=2, max_bytes=5_000_000)
    config = _config("release")
    cache.get_or_load("fortigate", "release-revision", lambda value=config: value)
    context = build_relationship_context(
        config, derived_cache=cache, cache_key=("fortigate", "release-revision"),
    )
    config_ref = weakref.ref(config)
    context_ref = weakref.ref(context)
    del context
    del config

    assert cache.evict("fortigate", "release-revision")
    gc.collect()
    assert config_ref() is None
    assert context_ref() is None

    address_config = _config("address-cache-release")
    address_config_ref = weakref.ref(address_config)
    address_config.objects.addresses.append(FGAddress(name="bound", vdom="root", associated_interface="port1"))
    policy_ref = weakref.ref(address_config.firewall.firewall_policies[0])
    index = build_address_binding_index(address_config)
    assert index is not None
    del address_config
    gc.collect()
    assert address_config_ref() is None
    del index
    gc.collect()
    assert policy_ref() is None


def test_policy_lookup_cache_is_bounded_and_owned_by_one_analysis(monkeypatch):
    from fwmigrate.vendors.fortigate import policy_lookup

    config = _config("lookup")
    calls = []

    def build(source, vdom):
        calls.append(vdom)
        return {"vdom": vdom}

    monkeypatch.setattr(policy_lookup, "_fg_build_lookup_bundle", build)
    cache = PolicyLookupCache(config)
    assert cache.get(config, "root") is cache.get(config, "ROOT")
    for number in range(8):
        cache.get(config, f"vdom-{number}")
    assert cache.get(config, "root") == {"vdom": "root"}
    assert calls.count("root") == 2
    import pytest
    with pytest.raises(ValueError, match="different configuration"):
        cache.get(_config("other"), "root")
