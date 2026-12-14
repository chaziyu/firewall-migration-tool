from __future__ import annotations

import json
import pytest

from fwmigrate.collection.checkpoint import CheckPointCollector
from fwmigrate.collection.contracts import CollectedSource, CollectionError, CollectionStatus
from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot
from fwmigrate.vendors.checkpoint.models import (
    CheckPointExportBundle,
    CheckPointResponse,
    CollectionStatus as CPStatus,
)
from fwmigrate.vendors.checkpoint.r81_commands import R81_COMMAND_REGISTRY


class _MockHTTPResponse:
    def __init__(self, status_code: int, payload: dict):
        self.status_code = status_code
        self._payload = payload
        self.content = json.dumps(payload).encode("utf-8")

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            err = requests.HTTPError(f"HTTP {self.status_code}")
            err.response = self
            raise err

    def json(self):
        return self._payload


class _MockMgmtSession:
    def __init__(self, handler):
        self.handler = handler
        self.headers = {}
        self.verify = True
        self.calls = []
        self.closed = False

    def post(self, url, json=None, **kwargs):
        cmd = url.rsplit("/", 1)[-1]
        self.calls.append((cmd, json or {}))
        status_code, payload = self.handler(cmd, json or {})
        return _MockHTTPResponse(status_code, payload)

    def close(self):
        self.closed = True


def _base_options(**overrides):
    opts = {
        "host": "mgmt.example.com",
        "port": 443,
        "username": "ro-admin",
        "password": "secret",
        "domain": "",
        "package": "",
        "layer": "",
        "gateway": "",
        "gaia_member": "",
        "gaia_host": "",
        "gaia_port": 22,
        "gaia_username": "",
        "gaia_password": "",
        "verify_tls": True,
    }
    opts.update(overrides)
    return opts


def test_phase1_login_requests_read_only_and_rejects_read_write():
    login_payloads = []

    def handler_ro(cmd, payload):
        if cmd == "login":
            login_payloads.append(payload)
            return 200, {"sid": "sid-1", "api-server-version": "1.9", "read-only": False}
        return 200, {}

    collector = CheckPointCollector(api_session_factory=lambda: _MockMgmtSession(handler_ro))
    with pytest.raises(CollectionError, match="authentication failed"):
        collector.test_connection(_base_options())
    assert login_payloads == [{"user": "ro-admin", "password": "secret", "read-only": True}]


def test_phase1_sms_with_unsupported_show_domains_and_optional_unsupported_command():
    def handler(cmd, payload):
        if cmd == "login":
            return 200, {
                "sid": "sid-sms",
                "api-server-version": "1.9",
                "read-only": True,
                "domain": {"uid": "dom-smc", "name": "SMC User", "domain-type": "data domain"},
            }
        if cmd == "show-domains":
            return 404, {"code": "generic_err_command_not_found", "message": "Requested API command: [show-domains] not found"}
        if cmd == "show-gateways-and-servers":
            return 200, {"objects": [{"uid": "gw-1", "name": "gw-main", "type": "simple-gateway"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-packages":
            return 200, {"objects": [{"uid": "pkg-1", "name": "Standard", "access-layers": [{"uid": "layer-1", "name": "Network"}]}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-access-layers":
            return 200, {"objects": [{"uid": "layer-1", "name": "Network"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-access-rulebase":
            return 200, {"uid": "layer-1", "name": "Network", "rulebase": [{"uid": "r1", "type": "access-rule"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-nat-rulebase":
            return 200, {"rulebase": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-https-rulebase":
            return 404, {"code": "generic_err_command_not_found", "message": "Command not found"}
        if cmd == "show-threat-layers":
            return 200, {"threat-layers": [], "from": 1, "to": 0, "total": 0}
        if cmd == "logout":
            return 200, {"message": "OK"}
        return 200, {"objects": [], "from": 1, "to": 0, "total": 0}

    collector = CheckPointCollector(api_session_factory=lambda: _MockMgmtSession(handler))
    result = collector.collect(_base_options(package="pkg-1", gateway="gw-1"))
    assert result.status == CollectionStatus.SUCCESS
    bundle = CheckPointExportBundle.model_validate_json(result.source_text)
    assert bundle.collection_scope == "standalone"
    assert bundle.selected_package_uid == "pkg-1"
    assert bundle.selected_gateway_uid == "gw-1"
    assert bundle.read_only_session is True


def test_phase1_unresolved_inline_layer_marks_parent_incomplete_and_snapshot_partial():
    def handler(cmd, payload):
        if cmd == "login":
            return 200, {"sid": "sid-1", "api-server-version": "1.9", "read-only": True}
        if cmd == "show-domains":
            return 200, {"objects": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-gateways-and-servers":
            return 200, {"objects": [{"uid": "gw-1", "name": "gw-main"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-packages":
            return 200, {"objects": [{"uid": "pkg-1", "name": "Standard", "access-layers": [{"uid": "layer-1", "name": "Network"}]}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-access-layers":
            return 200, {"objects": [{"uid": "layer-1", "name": "Network"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-access-rulebase":
            return 200, {
                "uid": "layer-1",
                "name": "Network",
                "rulebase": [{"uid": "r1", "type": "access-rule", "inline-layer": "missing-inline-uid"}],
                "from": 1,
                "to": 1,
                "total": 1,
            }
        if cmd == "show-nat-rulebase":
            return 200, {"rulebase": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-threat-layers":
            return 200, {"threat-layers": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-https-rulebase":
            return 200, {"rulebase": [], "from": 1, "to": 0, "total": 0}
        if cmd == "logout":
            return 200, {"message": "OK"}
        return 200, {"objects": [], "from": 1, "to": 0, "total": 0}

    collector = CheckPointCollector(api_session_factory=lambda: _MockMgmtSession(handler))
    result = collector.collect(_base_options(package="Standard"))
    assert result.status == CollectionStatus.PARTIAL
    bundle = CheckPointExportBundle.model_validate_json(result.source_text)
    parent_records = [rec for rec in bundle.collection_completeness.values() if rec.command == "show-access-rulebase" and rec.layer == "Network"]
    assert parent_records and parent_records[0].complete is False

    # Snapshot export & import also enforce Check Point coverage
    snap = make_snapshot(CollectedSource(
        vendor_id="checkpoint",
        source_text=result.source_text,
        source_name="live-checkpoint.json",
        method="management-api",
        status=CollectionStatus.SUCCESS,  # even if caller claimed SUCCESS
        metadata={"domain": "", "package": "Standard"},
        parts=result.parts,
    ))
    assert snap["status"] == "PARTIAL"
    parsed = parse_snapshot(json.dumps(snap).encode("utf-8"))
    assert parsed.status == CollectionStatus.PARTIAL


def test_phase1_ambiguous_mds_domain_fails_closed():
    def handler(cmd, payload):
        if cmd == "login":
            return 200, {"sid": "sid-mds", "api-server-version": "1.9", "read-only": True, "domain": {"domain-type": "mds"}}
        if cmd == "show-domains":
            return 200, {
                "objects": [
                    {"uid": "d1", "name": "Tenant-A", "type": "domain"},
                    {"uid": "d2", "name": "Tenant-B", "type": "domain"},
                ],
                "from": 1,
                "to": 2,
                "total": 2,
            }
        if cmd == "logout":
            return 200, {"message": "OK"}
        return 200, {"objects": [], "from": 1, "to": 0, "total": 0}

    collector = CheckPointCollector(api_session_factory=lambda: _MockMgmtSession(handler))
    with pytest.raises(CollectionError, match="no usable source configuration"):
        collector.collect(_base_options())


@pytest.mark.parametrize(
    ("api_version", "expected_release"),
    [("1.8", "R81"), ("1.8.1", "R81.10"), ("1.9", "R81.20"), ("2.0", "R82")],
)
def test_phase2_version_discovery_and_capability_filtering(api_version, expected_release):
    from fwmigrate.vendors.checkpoint.r81_commands import R81CommandSpec, validate_command_spec

    for spec in R81_COMMAND_REGISTRY.values():
        assert validate_command_spec(spec) == []

    custom_registry = {
        **R81_COMMAND_REGISTRY,
        "show-r82-only-feature": R81CommandSpec("show-r82-only-feature", minimum_api_version="2.0"),
    }

    called = []

    def handler(cmd, payload):
        called.append(cmd)
        if cmd == "login":
            return 200, {"sid": "sid-v", "api-server-version": api_version, "read-only": True}
        if cmd == "show-domains":
            return 200, {"objects": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-gateways-and-servers":
            return 200, {"objects": [{"uid": "gw-1", "name": "gw"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-packages":
            return 200, {"objects": [{"uid": "pkg-1", "name": "Standard", "access-layers": ["Network"]}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-access-layers":
            return 200, {"objects": [{"uid": "layer-1", "name": "Network"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-access-rulebase":
            return 200, {"uid": "layer-1", "name": "Network", "rulebase": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-nat-rulebase":
            return 200, {"rulebase": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-threat-layers":
            return 200, {"threat-layers": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-https-rulebase":
            return 200, {"rulebase": [], "from": 1, "to": 0, "total": 0}
        if cmd == "logout":
            return 200, {"message": "OK"}
        return 200, {"objects": [], "from": 1, "to": 0, "total": 0}

    collector = CheckPointCollector(
        api_session_factory=lambda: _MockMgmtSession(handler),
        command_registry=custom_registry,
    )
    result = collector.collect(_base_options(package="Standard"))
    assert result.status == CollectionStatus.SUCCESS
    bundle = CheckPointExportBundle.model_validate_json(result.source_text)
    assert bundle.management_release == expected_release
    if api_version == "2.0":
        assert "show-r82-only-feature" in called
    else:
        assert "show-r82-only-feature" not in called
        rec = bundle.collection_completeness["show-r82-only-feature"]
        assert rec.status == CPStatus.UNSUPPORTED_COMMAND
        assert bundle.unsupported_command_count >= 1


def test_phase2_invalid_pagination_types_rejected():
    def handler(cmd, payload):
        if cmd == "login":
            return 200, {"sid": "sid-1", "api-server-version": "1.9", "read-only": True}
        if cmd == "show-hosts":
            return 200, {"objects": [{"uid": "h1"}], "from": True, "to": 1, "total": "1"}
        return 200, {"objects": [], "from": 1, "to": 0, "total": 0}

    session = _MockMgmtSession(handler)
    bundle = CheckPointExportBundle()
    parts = []
    CheckPointCollector()._collect_command(
        session, "https://mgmt/web_api/", "show-hosts",
        R81_COMMAND_REGISTRY["show-hosts"], None,
        bundle, parts, _base_options(), {},
    )
    assert parts[0].status == CPStatus.API_ERROR.value
    assert bundle.collection_completeness["show-hosts"].complete is False


def test_phase3_dependency_resolution_and_coverage_report():
    show_object_calls = []

    def handler(cmd, payload):
        if cmd == "login":
            return 200, {"sid": "sid-p3", "api-server-version": "1.9", "read-only": True}
        if cmd == "show-domains":
            return 200, {"objects": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-gateways-and-servers":
            return 200, {"objects": [{"uid": "gw-1", "name": "gw"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-packages":
            return 200, {
                "objects": [{
                    "uid": "pkg-1",
                    "name": "Standard",
                    "access-layers": ["Network"],
                    "https-inspection-layers": [{"uid": "hl-1", "name": "HTTPS-Layer"}],
                }],
                "from": 1, "to": 1, "total": 1,
            }
        if cmd == "show-access-layers":
            return 200, {"objects": [{"uid": "layer-1", "name": "Network"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-access-rulebase":
            return 200, {
                "uid": "layer-1",
                "name": "Network",
                "rulebase": [{
                    "uid": "r1",
                    "type": "access-rule",
                    "source": [{"uid": "ext-host-1"}],
                    "destination": [{"uid": "missing-uid-2"}],
                }],
                "from": 1, "to": 1, "total": 1,
            }
        if cmd == "show-nat-rulebase":
            return 200, {"rulebase": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-threat-layers":
            return 200, {"threat-layers": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-https-rulebase":
            assert payload.get("name") == "HTTPS-Layer"
            return 200, {"rulebase": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-object":
            show_object_calls.append(payload.get("uid"))
            if payload.get("uid") == "ext-host-1":
                return 200, {"object": {"uid": "ext-host-1", "name": "ext-host", "type": "host", "ipv4-address": "10.0.0.5"}}
            return 404, {"code": "generic_err_object_not_found", "message": "Not found"}
        if cmd == "logout":
            return 200, {"message": "OK"}
        return 200, {"objects": [], "from": 1, "to": 0, "total": 0}

    collector = CheckPointCollector(api_session_factory=lambda: _MockMgmtSession(handler))
    result = collector.collect(_base_options(package="Standard"))
    assert result.status == CollectionStatus.SUCCESS
    assert set(show_object_calls) == {"ext-host-1", "missing-uid-2"}
    bundle = CheckPointExportBundle.model_validate_json(result.source_text)
    assert any(r.command == "show-object" and r.data["objects"][0]["uid"] == "ext-host-1" for r in bundle.responses)
    assert bundle.coverage_report is not None
    assert bundle.coverage_report["unresolved_dependencies"] == ["missing-uid-2"]


def test_phase4_gaia_multi_member_cluster_isolation_and_output_validation():
    class _ClusterGaiaConn:
        def __init__(self, hostname, truncated=False):
            self.hostname = hostname
            self.truncated = truncated
            self.disconnected = False

        def send_command(self, cmd, **kwargs):
            if cmd == "show hostname":
                return self.hostname
            if cmd == "show version product":
                return "Check Point Gaia R81.20"
            if cmd == "show configuration":
                if self.truncated:
                    return "set interface eth0 state on\n-- More --"
                return f"# {self.hostname}\nset interface eth0 ipv4-address 192.0.2.1 mask-length 24"
            return ""

        def disconnect(self):
            self.disconnected = True

    connections = {
        "192.0.2.21": _ClusterGaiaConn("Member-A"),
        "192.0.2.22": _ClusterGaiaConn("Member-B"),
    }
    bundle = CheckPointExportBundle(responses=[
        CheckPointResponse(command="show-gateways-and-servers", data={"objects": [{
            "uid": "cluster-1", "name": "Cluster-A", "type": "cluster",
            "members": [
                {"uid": "member-a", "name": "Member-A", "ipv4-address": "192.0.2.21"},
                {"uid": "member-b", "name": "Member-B", "ipv4-address": "192.0.2.22"},
            ],
        }]}),
    ])
    parts = []
    collector = CheckPointCollector(gaia_connection_factory=lambda **kw: connections[kw["host"]])
    collector._collect_gaia({
        "gateway": "cluster-1",
        "gaia_member": "member-a,member-b",
        "gaia_host": "192.0.2.20",
        "gaia_port": 22,
        "gaia_username": "reader",
        "gaia_password": "secret",
    }, bundle, parts)

    configs = [r for r in bundle.gaia_responses if r["command"] == "gaia/show-configuration"]
    assert len(configs) == 2
    assert {c["cluster_member"] for c in configs} == {"member-a", "member-b"}
    assert {c["evidence_class"] for c in configs} == {"config"}
    assert any(r["evidence_class"] == "operational" for r in bundle.gaia_responses)
    assert all(conn.disconnected for conn in connections.values())

    # Truncated output must be rejected as API_ERROR
    trunc_bundle = CheckPointExportBundle(responses=[
        CheckPointResponse(command="show-gateways-and-servers", data={"objects": [{"uid": "gw-1", "name": "GW-A", "type": "simple-gateway"}]}),
    ])
    trunc_parts = []
    CheckPointCollector(gaia_connection_factory=lambda **kw: _ClusterGaiaConn("GW-A", truncated=True))._collect_gaia({
        "gateway": "GW-A", "gaia_member": None, "gaia_host": "192.0.2.10",
        "gaia_port": 22, "gaia_username": "reader", "gaia_password": "secret",
    }, trunc_bundle, trunc_parts)
    trunc_cfg = next(r for r in trunc_bundle.gaia_responses if r["command"] == "gaia/show-configuration")
    assert trunc_cfg["collection_status"] == CPStatus.API_ERROR.value


def test_phase5_retry_reauth_tls_ssh_key_and_progress(tmp_path):
    ca_file = tmp_path / "corp-ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
    key_file = tmp_path / "id_ed25519"
    key_file.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n", encoding="utf-8")

    collector = CheckPointCollector()
    opts = collector.validate_options({
        "host": "mgmt.example.com",
        "port": 443,
        "username": "ro-admin",
        "password": "secret",
        "ca_bundle": str(ca_file),
        "gaia_host": "192.0.2.10",
        "gaia_username": "gaia-ro",
        "gaia_key_file": str(key_file),
    })
    assert opts["ca_bundle"] == str(ca_file)
    assert opts["gaia_key_file"] == str(key_file)
    with pytest.raises(ValueError, match="cannot be disabled"):
        collector.validate_options({"host": "mgmt.example.com", "username": "ro", "password": "pw", "verify_tls": False})

    # Retry on transient 503 + reauth on 401 + progress callback + guaranteed logout
    attempts = {"hosts": 0, "networks": 0, "logins": 0, "logouts": 0}
    progress_events = []

    def handler(cmd, payload):
        if cmd == "login":
            attempts["logins"] += 1
            return 200, {"sid": f"sid-{attempts['logins']}", "api-server-version": "1.9", "read-only": True}
        if cmd == "logout":
            attempts["logouts"] += 1
            return 200, {"message": "OK"}
        if cmd == "show-domains":
            return 200, {"objects": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-hosts":
            attempts["hosts"] += 1
            if attempts["hosts"] == 1:
                return 503, {"code": "err_unavailable", "message": "Busy"}
            return 200, {"objects": [{"uid": "h1", "name": "host1"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-networks":
            attempts["networks"] += 1
            if attempts["networks"] == 1:
                return 401, {"code": "generic_err_session_expired", "message": "Session expired"}
            return 200, {"objects": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-gateways-and-servers":
            return 200, {"objects": [{"uid": "gw-1", "name": "gw"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-packages":
            return 200, {"objects": [{"uid": "pkg-1", "name": "Standard", "access-layers": ["Network"]}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-access-layers":
            return 200, {"objects": [{"uid": "layer-1", "name": "Network"}], "from": 1, "to": 1, "total": 1}
        if cmd in {"show-access-rulebase", "show-nat-rulebase", "show-https-rulebase"}:
            return 200, {"rulebase": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-threat-layers":
            return 200, {"threat-layers": [], "from": 1, "to": 0, "total": 0}
        return 200, {"objects": [], "from": 1, "to": 0, "total": 0}

    live_collector = CheckPointCollector(api_session_factory=lambda: _MockMgmtSession(handler))
    result = live_collector.collect(
        _base_options(package="Standard", _retry_delay=0.0),
        progress_callback=progress_events.append,
    )
    assert result.status == CollectionStatus.SUCCESS
    assert attempts["hosts"] == 2
    assert attempts["networks"] == 2
    assert attempts["logins"] == 2
    assert attempts["logouts"] >= 1
    assert len(progress_events) == len(R81_COMMAND_REGISTRY)
    assert "sid-1" not in result.source_text
    assert "secret" not in result.source_text

    # Cancellation still guarantees logout
    cancel_logouts = {"count": 0}

    def cancel_handler(cmd, payload):
        if cmd == "login":
            return 200, {"sid": "sid-cancel", "api-server-version": "1.9", "read-only": True}
        if cmd == "logout":
            cancel_logouts["count"] += 1
            return 200, {"message": "OK"}
        return 200, {"objects": [], "from": 1, "to": 0, "total": 0}

    cancel_collector = CheckPointCollector(api_session_factory=lambda: _MockMgmtSession(cancel_handler))
    with pytest.raises(CollectionError, match="cancelled"):
        cancel_collector.collect(_base_options(), cancel_check=lambda: True)
    assert cancel_logouts["count"] == 1


def test_phase5_large_inventory_and_rulebase_pagination_benchmark():
    total_hosts = 2000
    total_rules = 1000

    def handler(cmd, payload):
        if cmd == "login":
            return 200, {"sid": "sid-bench", "api-server-version": "1.9", "read-only": True}
        if cmd == "logout":
            return 200, {"message": "OK"}
        if cmd == "show-domains":
            return 200, {"objects": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-hosts":
            offset = payload.get("offset", 0)
            limit = payload.get("limit", 500)
            batch = [
                {"uid": f"h-{i}", "name": f"host-{i}", "type": "host", "ipv4-address": f"10.{(i >> 8) & 255}.{i & 255}.1"}
                for i in range(offset + 1, min(offset + limit, total_hosts) + 1)
            ]
            return 200, {"objects": batch, "from": offset + 1, "to": offset + len(batch), "total": total_hosts}
        if cmd == "show-gateways-and-servers":
            return 200, {"objects": [{"uid": "gw-1", "name": "gw"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-packages":
            return 200, {"objects": [{"uid": "pkg-1", "name": "Standard", "access-layers": ["Network"]}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-access-layers":
            return 200, {"objects": [{"uid": "layer-1", "name": "Network"}], "from": 1, "to": 1, "total": 1}
        if cmd == "show-access-rulebase":
            offset = payload.get("offset", 0)
            limit = payload.get("limit", 500)
            batch = [
                {"uid": f"r-{i}", "type": "access-rule", "rule-number": i}
                for i in range(offset + 1, min(offset + limit, total_rules) + 1)
            ]
            return 200, {"uid": "layer-1", "name": "Network", "rulebase": batch, "from": offset + 1, "to": offset + len(batch), "total": total_rules}
        if cmd in {"show-nat-rulebase", "show-https-rulebase"}:
            return 200, {"rulebase": [], "from": 1, "to": 0, "total": 0}
        if cmd == "show-threat-layers":
            return 200, {"threat-layers": [], "from": 1, "to": 0, "total": 0}
        return 200, {"objects": [], "from": 1, "to": 0, "total": 0}

    collector = CheckPointCollector(api_session_factory=lambda: _MockMgmtSession(handler))
    result = collector.collect(_base_options(package="Standard"))
    assert result.status == CollectionStatus.SUCCESS
    bundle = CheckPointExportBundle.model_validate_json(result.source_text)
    assert bundle.collection_completeness["show-hosts"].object_count == total_hosts
    access_rec = next(r for r in bundle.collection_completeness.values() if r.command == "show-access-rulebase")
    assert access_rec.object_count == total_rules
