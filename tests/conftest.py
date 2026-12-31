"""Shared pytest fixtures for backend test suites."""

from __future__ import annotations

from functools import lru_cache
import pytest

from tests.support.analysis import analyze_source_cached, read_fixture
from tests.support.web import make_app


@lru_cache(maxsize=None)
def _cached_rsa_3072_pair():
    from cryptography.hazmat.primitives.asymmetric import rsa

    first = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    second = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return first, second


@pytest.fixture(scope="session")
def public_app():
    """Shared read-only/stateless FastAPI app in public mode."""
    return make_app(WEB_MODE="public", API_RATE_LIMIT_PER_MINUTE=10_000)


@pytest.fixture(scope="session")
def local_app():
    """Shared FastAPI app in local mode with high test rate limit."""
    return make_app(WEB_MODE="local", API_RATE_LIMIT_PER_MINUTE=10_000)


@pytest.fixture(scope="session")
def public_client(public_app):
    """Test client bound to ``public_app``."""
    from fastapi.testclient import TestClient

    return TestClient(public_app, base_url="http://127.0.0.1:5000", client=("127.0.0.1", 50000))


@pytest.fixture(scope="session")
def local_client(local_app):
    """Test client bound to ``local_app``."""
    from fastapi.testclient import TestClient

    return TestClient(local_app, base_url="http://127.0.0.1:5000", client=("127.0.0.1", 50000))


@pytest.fixture(scope="session")
def rsa_3072_keypair():
    """Cached pair of synthetic RSA-3072 private keys for manifest signing tests."""
    return _cached_rsa_3072_pair()


@pytest.fixture(scope="session")
def read_fixture_text():
    """Return cached fixture reader callable."""
    return read_fixture


@pytest.fixture(scope="session")
def analyze_vendor_source():
    """Return cached source analyzer callable."""
    return analyze_source_cached
