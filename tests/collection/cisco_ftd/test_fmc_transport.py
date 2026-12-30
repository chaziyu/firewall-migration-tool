import json
import pytest

from fwmigrate.collection.cisco_ftd import CiscoFTDCollector
from fwmigrate.collection.cisco_ftd.fmc.rest.transport import detect_server_version
from fwmigrate.collection.contracts import CollectedSource, CollectionError, CollectionPart, CollectionStatus
from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot
from fwmigrate.collection.snapshot import sanitize_source
from fwmigrate.vendors.cisco_ftd.fmc.rest.adapter import CiscoFMCBundleParser, FMC_BUNDLE_FORMAT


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
        self.headers = {}
        self._fmc_options = {}
        self.closed = False
        self.verify = True

    def get(self, *_args, **_kwargs):
        return next(self.responses)

    def post(self, *_args, **kwargs):
        self.last_post = kwargs
        return Response({}, headers={"X-auth-access-token": "new-access", "X-auth-refresh-token": "new-refresh"})

    def close(self):
        self.closed = True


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


def test_invalid_credentials_raise_collection_error_without_secret():
    class AuthFailSession(Session):
        def post(self, *_args, **_kwargs):
            return Response({}, status=401)

    collector = CiscoFTDCollector(session_factory=lambda: AuthFailSession([]))
    options = collector.validate_options({
        "host": "fmc.example", "port": 443, "username": "admin", "password": "secret-password",
    })

    with pytest.raises(CollectionError) as exc_info:
        collector.test_connection(options)
    assert "secret-password" not in str(exc_info.value)


def test_refresh_failure_falls_back_to_basic_auth():
    class RefreshFallbackSession(Session):
        def __init__(self, responses):
            super().__init__(responses)
            self.posts = []

        def post(self, url, **kwargs):
            self.posts.append((url, kwargs))
            if url.endswith("/refreshtoken"):
                return Response({}, status=401)
            return Response({}, headers={"X-auth-access-token": "fresh-access", "X-auth-refresh-token": "fresh-refresh"})

    collector = CiscoFTDCollector()
    session = RefreshFallbackSession([
        Response({}, status=401),
        Response({"items": [{"id": "one"}], "paging": {"total": 1}}),
    ])
    session.headers = {"X-auth-refresh-token": "expired-refresh"}
    session._fmc_options = {"username": "u", "password": "p"}

    items, complete, reason = collector._pages(session, "https://fmc.example", "/api/list")

    assert items == [{"id": "one"}]
    assert complete and reason is None
    assert len(session.posts) == 2
    assert session.posts[0][0].endswith("/auth/refreshtoken")
    assert session.posts[1][0].endswith("/auth/generatetoken")
    assert session.posts[1][1]["auth"] == ("u", "p")


def test_domain_uuid_header_fallback_and_server_version_detection():
    class DomainHeaderSession(Session):
        def post(self, *_args, **_kwargs):
            return Response({}, headers={
                "X-auth-access-token": "access-1",
                "DOMAIN_UUID": "domain-uuid-123",
            })

    collector = CiscoFTDCollector(session_factory=lambda: DomainHeaderSession([
        Response({"items": [{"serverVersion": "7.6.0 (build 123)", "vdbVersion": "380"}]}),
    ]))
    options = collector.validate_options({"host": "fmc.example", "port": 443, "username": "u", "password": "p"})
    session, base, domain = collector._session(options)
    version_info = detect_server_version(session, base, get_fn=collector._get)

    assert domain == {"id": "domain-uuid-123", "name": "domain-uuid-123"}
    assert version_info["fmc_version"] == "7.6.0"
    assert version_info["vdb_version"] == "380"


def test_custom_ca_cert_validation_and_session_verify(tmp_path):
    ca_file = tmp_path / "fmc-ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", encoding="utf-8")

    class DomainSession(Session):
        def post(self, *_args, **_kwargs):
            return Response({}, headers={
                "X-auth-access-token": "access-1",
                "DOMAINS": json.dumps([{"uuid": "d1", "name": "Global"}]),
            })

    collector = CiscoFTDCollector(session_factory=lambda: DomainSession([]))
    options = collector.validate_options({
        "host": "fmc.example", "port": 443, "username": "u", "password": "p", "ca_cert": str(ca_file),
    })
    session, _, _ = collector._session(options)
    assert session.verify == str(ca_file)

    with pytest.raises(ValueError, match="Custom CA certificate"):
        collector.validate_options({
            "host": "fmc.example", "port": 443, "username": "u", "password": "p", "ca_cert": str(tmp_path / "missing.pem"),
        })
    with pytest.raises(ValueError, match="TLS certificate verification"):
        collector.validate_options({
            "host": "fmc.example", "port": 443, "username": "u", "password": "p", "verify_tls": False,
        })


def test_redirect_rejected_on_auth_and_get():
    class RedirectAuthSession(Session):
        def post(self, *_args, **_kwargs):
            resp = Response({}, status=302)
            resp.is_redirect = True
            return resp

    collector = CiscoFTDCollector(session_factory=lambda: RedirectAuthSession([]))
    options = collector.validate_options({"host": "fmc.example", "port": 443, "username": "u", "password": "p"})
    with pytest.raises(CollectionError, match="redirect"):
        collector.test_connection(options)

    redirect_get = Response({}, status=302)
    redirect_get.is_redirect = True
    items, complete, reason = collector._pages(Session([redirect_get]), "https://fmc.example", "/api/list")
    assert items == []
    assert not complete
    assert reason == "API_ERROR"


def test_pagination_list_next_links_count_and_duplicate_detection():
    collector = CiscoFTDCollector()
    session = Session([
        Response({"items": [{"id": "a"}], "paging": {"count": 1, "total": 2, "next": ["https://fmc.example/api/list?offset=1"]}}),
        Response({"items": [{"id": "b"}], "paging": {"count": 2, "total": 2, "next": []}}),
    ])
    items, complete, reason = collector._pages(session, "https://fmc.example", "/api/list")
    assert [i["id"] for i in items] == ["a", "b"]
    assert complete and reason is None

    dup_session = Session([
        Response({"items": [{"id": "a"}, {"id": "a"}], "paging": {"total": 2}}),
    ])
    items, complete, reason = collector._pages(dup_session, "https://fmc.example", "/api/list")
    assert not complete
    assert reason == "DUPLICATE_RECORDS"


def test_singleton_and_error_classification_and_detail_cache():
    collector = CiscoFTDCollector()
    items, complete, reason = collector._pages(
        Session([Response({"id": "dhcp-1", "enabled": True})]),
        "https://fmc.example",
        "/api/fmc_config/v1/domain/d/devices/devicerecords/dev1/dhcp/dhcpserver",
    )
    assert complete and reason is None
    assert items == [{"id": "dhcp-1", "enabled": True}]

    class HttpError(RuntimeError):
        def __init__(self, status_code):
            super().__init__(f"HTTP {status_code}")
            self.response = Response({}, status=status_code)

    class ErrorSession(Session):
        def __init__(self, status_code):
            super().__init__([])
            self.status_code = status_code

        def get(self, *_args, **_kwargs):
            raise HttpError(self.status_code)

    _, complete_403, reason_403 = collector._pages(ErrorSession(403), "https://fmc.example", "/api/list")
    assert not complete_403 and reason_403 == "PERMISSION_DENIED"

    _, complete_404, reason_404 = collector._pages(ErrorSession(404), "https://fmc.example", "/api/list")
    assert not complete_404 and reason_404 == "UNSUPPORTED_ENDPOINT"

    cache = {}
    detail_calls = 0

    class CacheSession(Session):
        def get(self, url, **_kwargs):
            nonlocal detail_calls
            if url.endswith("/object/hosts/h1"):
                detail_calls += 1
                return Response({"id": "h1", "type": "Host", "value": "192.0.2.10"})
            return Response({
                "items": [{"id": "h1", "name": "H1", "links": {"self": "https://fmc.example/api/fmc_config/v1/domain/d/object/hosts/h1"}}],
                "paging": {"total": 1},
            })

    cache_session = CacheSession([])
    first, ok1, _ = collector._pages(cache_session, "https://fmc.example", "/api/fmc_config/v1/domain/d/object/networkaddresses", cache=cache)
    second, ok2, _ = collector._pages(cache_session, "https://fmc.example", "/api/fmc_config/v1/domain/d/object/networkaddresses", cache=cache)
    assert ok1 and ok2
    assert first[0]["value"] == "192.0.2.10"
    assert second[0]["value"] == "192.0.2.10"
    assert detail_calls == 1


def test_device_scoped_discovery_inheritance_nat_order_and_snapshot_parity():
    routes = {
        "/api/fmc_platform/v1/info/serverversion": {"items": [{"serverVersion": "7.6.0 (build 10)"}]},
        "/devices/devicerecords?expanded=true": {"items": [
            {"id": "dev-1", "name": "FTD-HA-1", "type": "Device", "model": "FPR-2110"},
            {"id": "dev-2", "name": "FTD-HA-2", "type": "Device", "model": "FPR-2110"},
            {"id": "dev-3", "name": "FTD-OTHER", "type": "Device", "model": "FPR-1010"},
        ], "paging": {"total": 3}},
        "/devices/devicerecords": {"items": [
            {"id": "dev-1", "name": "FTD-HA-1", "type": "Device", "model": "FPR-2110"},
            {"id": "dev-2", "name": "FTD-HA-2", "type": "Device", "model": "FPR-2110"},
            {"id": "dev-3", "name": "FTD-OTHER", "type": "Device", "model": "FPR-1010"},
        ], "paging": {"total": 3}},
        "/devicegroups/devicegrouprecords": {"items": [], "paging": {"total": 0}},
        "/devicehapairs/ftddevicehapairs": {"items": [
            {"id": "ha-1", "name": "HA-PAIR", "primary": {"id": "dev-1"}, "secondary": {"id": "dev-2"}}
        ], "paging": {"total": 1}},
        "/deviceclusters/ftddeviceclusters": {"items": [], "paging": {"total": 0}},
        "/assignment/policyassignments": {"items": [
            {"id": "pa-1", "policy": {"id": "acp-child", "type": "AccessPolicy"}, "targets": [{"id": "ha-1", "type": "DeviceHAPair"}]},
            {"id": "pa-2", "policy": {"id": "nat-1", "type": "FTDNatPolicy"}, "targets": [{"id": "ha-1", "type": "DeviceHAPair"}]},
            {"id": "pa-3", "policy": {"id": "acp-other", "type": "AccessPolicy"}, "targets": [{"id": "dev-3", "type": "Device"}]},
        ], "paging": {"total": 3}},
        "/policy/accesspolicies?expanded=true": {"items": [
            {"id": "acp-child", "name": "Child-ACP", "defaultAction": {"action": "BLOCK"}},
            {"id": "acp-parent", "name": "Parent-ACP", "defaultAction": {"action": "BLOCK"}},
            {"id": "acp-other", "name": "Other-ACP", "defaultAction": {"action": "ALLOW"}},
        ], "paging": {"total": 3}},
        "/policy/accesspolicies/acp-child/inheritancesettings?expanded=true": {"items": [
            {"basePolicy": {"id": "acp-parent", "name": "Parent-ACP"}}
        ], "paging": {"total": 1}},
        "/policy/accesspolicies/acp-parent/inheritancesettings?expanded=true": {"items": [
            {"basePolicy": {"id": "acp-child", "name": "Child-ACP"}}
        ], "paging": {"total": 1}},
        "/policy/accesspolicies/acp-child/accessrules?expanded=true": {"items": [
            {"id": "r-child", "name": "Allow-App", "action": "ALLOW"}
        ], "paging": {"total": 1}},
        "/policy/accesspolicies/acp-parent/accessrules?expanded=true": {"items": [
            {"id": "r-parent", "name": "Mandatory-Deny", "action": "BLOCK", "section": "mandatory"}
        ], "paging": {"total": 1}},
        "/policy/ftdnatpolicies": {"items": [{"id": "nat-1", "name": "Main-NAT"}], "paging": {"total": 1}},
        "/policy/ftdnatpolicies/nat-1/manualnatrules?expanded=true": {"items": [
            {"id": "m1", "section": "BEFORE_AUTO"},
            {"id": "m2", "section": "AFTER_AUTO"},
        ], "paging": {"total": 2}},
        "/policy/ftdnatpolicies/nat-1/autonatrules?expanded=true": {"items": [{"id": "a1"}], "paging": {"total": 1}},
        "/deployment/deployabledevices": {"items": [{"device": {"id": "dev-1"}, "canBeDeployed": True}], "paging": {"total": 1}},
        "/deployment/deployabledevices/dev-1/deployments": {"items": [{"id": "dep-1", "status": "SUCCEEDED"}], "paging": {"total": 1}},
    }

    class ScopedFMC_Session(Session):
        def post(self, *_args, **_kwargs):
            return Response({}, headers={
                "X-auth-access-token": "access-1",
                "DOMAINS": json.dumps([{"uuid": "dom-1", "name": "Global"}]),
            })

        def get(self, url, **_kwargs):
            for suffix, payload in routes.items():
                if url.endswith(suffix):
                    return Response(payload)
            base_url = url.split("?")[0]
            for suffix, payload in routes.items():
                if base_url.endswith(suffix):
                    return Response(payload)
            return Response({"items": [], "paging": {"total": 0}})

    collector = CiscoFTDCollector(session_factory=lambda: ScopedFMC_Session([]))
    discover_opts = collector.validate_options({"host": "fmc.example", "port": 443, "username": "u", "password": "p"})
    discovered = collector.discover(discover_opts)
    assert discovered["fmc_version"] == "7.6.0"
    assert len(discovered["devices"]) == 3
    assert discovered["ha_pairs"][0]["id"] == "ha-1"

    collect_opts = collector.validate_options({
        "host": "fmc.example", "port": 443, "username": "u", "password": "p",
        "scope": "device", "device_id": "dev-1",
    })
    source = collector.collect(collect_opts)
    bundle = json.loads(source.source_text)

    assert [d["id"] for d in bundle["devices"]] == ["dev-1", "dev-2"]
    assert [p["id"] for p in bundle["access_policies"]] == ["acp-child", "acp-parent"]
    assert [p["id"] for p in bundle["nat_policies"]] == ["nat-1"]
    assert [r["id"] for r in bundle["nat_policies"][0]["manual_rules_before_auto"]] == ["m1"]
    assert [r["id"] for r in bundle["nat_policies"][0]["auto_rules"]] == ["a1"]
    assert [r["id"] for r in bundle["nat_policies"][0]["manual_rules_after_auto"]] == ["m2"]
    assert bundle["scope"] == {"type": "device", "domain_id": "dom-1", "device_ids": ["dev-1"]}
    assert bundle["collection_evidence"]["pending_changes"] == "yes"
    assert bundle["fmc_version"] == "7.6.0"

    snapshot = make_snapshot(source)
    restored = parse_snapshot(json.dumps(snapshot).encode())
    parsed_cfg = CiscoFMCBundleParser(restored.source_text).parse_source()
    assert len(parsed_cfg.access_control_policies) == 2
    assert len(parsed_cfg.nat_policies) == 1

    domain_opts = collector.validate_options({"host": "fmc.example", "port": 443, "username": "u", "password": "p"})
    domain_source = collector.collect(domain_opts)
    domain_bundle = json.loads(domain_source.source_text)
    assert domain_bundle["scope"]["type"] == "domain"
    assert [d["id"] for d in domain_bundle["devices"]] == ["dev-1", "dev-2", "dev-3"]
    assert domain_bundle["objects"]["ha_pairs"][0]["id"] == "ha-1"
