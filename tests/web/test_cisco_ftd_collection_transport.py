from fwmigrate.collection.cisco_ftd import CiscoFTDCollector
from fwmigrate.collection.contracts import CollectedSource, CollectionPart, CollectionStatus
from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot
from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.vendors.cisco_ftd.fmc.fmc_adapter import CiscoFMCBundleParser, FMC_BUNDLE_FORMAT
import json


class Response:
    def __init__(self, data, status=200, content=b"{}", headers=None):
        self._data = data
        self.status_code = status
        self.content = content
        self.headers = headers or {}
        self.is_redirect = False

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError("http error")


class Session:
    headers = {}
    _fmc_options = {}

    def __init__(self, responses):
        self.responses = iter(responses)

    def get(self, *_args, **_kwargs):
        return next(self.responses)

    def post(self, *_args, **kwargs):
        self.last_post = kwargs
        return Response({}, headers={"X-auth-access-token": "new-access", "X-auth-refresh-token": "new-refresh"})


def test_detail_failure_keeps_list_record_and_marks_partial():
    collector = CiscoFTDCollector()
    session = Session([
        Response({"items": [{"id": "p1", "name": "Policy"}], "paging": {"total": 1}}),
        Response({}, status=500),
    ])

    items, complete, reason = collector._pages(
        session, "https://fmc.example", "/api/fmc_config/v1/domain/d/policy/accesspolicies"
    )

    assert items == [{"id": "p1", "name": "Policy"}]
    assert not complete
    assert reason == "DETAIL_UNAVAILABLE"


def test_cross_origin_pagination_link_is_rejected():
    collector = CiscoFTDCollector()
    session = Session([Response({
        "items": [{"id": "one"}], "paging": {"total": 2, "next": {"href": "https://evil.example/next"}}
    })])

    items, complete, reason = collector._pages(session, "https://fmc.example", "/api/list")

    assert items == [{"id": "one"}]
    assert not complete
    assert reason == "MALFORMED_RESPONSE"


def test_expired_access_token_refreshes_and_resumes_paging():
    collector = CiscoFTDCollector()
    session = Session([
        Response({}, status=401),
        Response({"items": [{"id": "one"}], "paging": {"total": 1}}),
    ])
    session.headers = {"X-auth-refresh-token": "old-refresh"}
    session._fmc_options = {"username": "u", "password": "p"}

    items, complete, reason = collector._pages(session, "https://fmc.example", "/api/list")

    assert items == [{"id": "one"}]
    assert complete and reason is None
    assert session.headers["X-auth-access-token"] == "new-access"
    assert session.last_post["headers"] == {"X-auth-refresh-token": "old-refresh"}


def test_snapshot_round_trips_long_virtual_router_part_names():
    name = "device/" + "d" * 80 + "/virtual_router/" + "v" * 80 + "/ipv4_static_routes"
    source = CollectedSource("cisco_asa", "show version\n", "router.cfg", "ssh",
                             CollectionStatus.SUCCESS, parts=(CollectionPart(name, "SUCCESS", True, 0),))

    restored = parse_snapshot(json.dumps(make_snapshot(source)).encode())

    assert restored.parts[0].name == name


def test_fmc_route_adapter_accepts_gateway_address_alias():
    payload = {
        "format": FMC_BUNDLE_FORMAT, "domain": {"id": "d", "name": "Domain"},
        "devices": [{"id": "dev", "name": "Firewall", "resources": {
            "ipv4_static_routes": [{"id": "r1", "name": "Route", "gatewayAddress": "192.0.2.1"}]
        }}], "objects": {}, "collection": {"status": "SUCCESS", "parts": []},
    }

    config = CiscoFMCBundleParser(json.dumps(payload)).parse_source()

    assert config.routes[0].gateway.value == "192.0.2.1"


def test_fmc_snapshot_sanitizer_redacts_nested_secret_aliases():
    payload = {"format": FMC_BUNDLE_FORMAT, "nested": [{
        "password": "pw", "accessToken": "access", "preSharedKey": "psk",
        "privateKey": "private", "radiusSharedSecret": "radius", "snmpAuthPassword": "snmp",
    }]}

    safe = json.loads(sanitize_source("cisco_ftd", json.dumps(payload)))

    assert set(safe["nested"][0].values()) == {"[REDACTED]"}
