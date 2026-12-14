import pytest

from fwmigrate.collection.cisco_ftd import CiscoFTDCollector
from fwmigrate.collection.cisco_ftd.fdm.discovery import discover_fdm
from fwmigrate.collection.cisco_ftd.fdm.transport import request_fdm
from fwmigrate.collection.contracts import CollectionError


class _Resp:
    def __init__(self, data, status=200, headers=None):
        self._data = data
        self.status_code = status
        self.headers = headers or {}
        self.is_redirect = False

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _Session:
    def __init__(self, get_responses=None, post_responses=None):
        self.get_responses = iter(get_responses or [])
        self.post_responses = iter(post_responses or [])
        self.headers = {}
        self._fdm_options = {}
        self.verify = True
        self.closed = False
        self.posts = []

    def get(self, *_args, **_kwargs):
        return next(self.get_responses)

    def post(self, url, **kwargs):
        self.posts.append((url, kwargs))
        return next(self.post_responses)

    def close(self):
        self.closed = True


def test_fdm_oauth_invalid_credentials_and_tls_enforcement(tmp_path):
    collector = CiscoFTDCollector(
        management_mode="fdm",
        session_factory=lambda: _Session(post_responses=[_Resp({}, status=401)]),
    )
    opts = collector.validate_options({
        "management_mode": "fdm",
        "host": "ftd.example",
        "port": 443,
        "username": "admin",
        "password": "secret-fdm-password",
    })
    with pytest.raises(CollectionError) as exc_info:
        collector.test_connection(opts)
    assert "secret-fdm-password" not in str(exc_info.value)

    with pytest.raises(ValueError, match="TLS certificate verification"):
        collector.validate_options({
            "management_mode": "fdm",
            "host": "ftd.example",
            "port": 443,
            "username": "admin",
            "password": "pw",
            "verify_tls": False,
        })

    ca_file = tmp_path / "fdm-ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", encoding="utf-8")
    ca_opts = collector.validate_options({
        "management_mode": "fdm",
        "host": "ftd.example",
        "port": 443,
        "username": "admin",
        "password": "pw",
        "ca_cert": str(ca_file),
    })
    assert ca_opts["ca_cert"] == str(ca_file)


def test_fdm_token_refresh_fallback_and_version_discovery():
    session = _Session(
        get_responses=[
            _Resp({}, status=401),
            _Resp({"supportedVersions": ["v5", "v7", "v6"]}),
            _Resp({"softwareVersion": "7.6.0", "hardwareModel": "FPR-1010", "hostname": "ftd-01", "haStatus": "STANDALONE"}),
        ],
        post_responses=[
            _Resp({}, status=401),  # refresh fails
            _Resp({"access_token": "fresh-tok", "refresh_token": "fresh-ref"}),  # password grant succeeds
        ],
    )
    session._fdm_refresh_token = "stale-ref"
    session._fdm_options = {"username": "admin", "password": "pw"}

    info = discover_fdm(session, "https://ftd.example", request_fn=request_fdm)

    assert info["api_version"] == "v7"
    assert info["supported_versions"] == ["v5", "v6", "v7"]
    assert info["software_version"] == "7.6.0"
    assert info["hardware_model"] == "FPR-1010"
    assert session.headers["Authorization"] == "Bearer fresh-tok"
    assert len(session.posts) == 2


def test_fdm_rejects_redirect_and_cross_origin_urls():
    redirect_resp = _Resp({}, status=302)
    redirect_resp.is_redirect = True
    session = _Session(get_responses=[redirect_resp])

    with pytest.raises(ValueError, match="redirect"):
        request_fdm(session, "https://ftd.example", "GET", "https://ftd.example/api/fdm/api/versions")

    with pytest.raises(ValueError, match="outside the authenticated HTTPS origin"):
        request_fdm(session, "https://ftd.example", "GET", "https://evil.example/api/fdm/api/versions")
