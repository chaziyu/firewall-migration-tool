"""Web API tests for source-only Cisco ASA -> FortiGate and PAN-OS offline workflows."""

from __future__ import annotations

import copy
import io
import zipfile

import pytest

from fwmigrate.web import create_app

SINGLE_ASA = """\
hostname asa-web-test
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.1 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.1.0.1 255.255.255.0
object network LAN_NET
 subnet 10.1.0.0 255.255.255.0
object service SVC_WEB
 service tcp destination eq 443
access-list INSIDE_IN extended permit tcp object LAN_NET any eq 443
access-group INSIDE_IN in interface inside
route outside 0.0.0.0 0.0.0.0 203.0.113.254 1
"""

PAIRS = [
    pytest.param(
        "cisco_asa_to_fortigate",
        {"interface_mapping": {"inside": "port1", "outside": "port2"}},
        "fortigate_config",
        ".conf",
        id="fortigate",
    ),
    pytest.param(
        "cisco_asa_to_palo_alto",
        {
            "interface_mapping": {"inside": "ethernet1/1", "outside": "ethernet1/2"},
            "zone_mapping": {"inside": "trust", "outside": "untrust"},
        },
        "palo_alto_config",
        ".set",
        id="palo_alto",
    ),
]


def _src():
    return {"vendor": "cisco_asa", "source_text": SINGLE_ASA, "source_name": "asa.cfg"}


def _client():
    app = create_app({"TESTING": True})
    return app.test_client()


@pytest.mark.parametrize("pair,options,stem,ext", PAIRS)
def test_retired_review_route_returns_404(pair, options, stem, ext):
    client = _client()
    resp = client.post(f"/api/migration/{pair}/review", json={"source": _src(), "options": options})
    assert resp.status_code == 404


@pytest.mark.parametrize("pair,options,stem,ext", PAIRS)
def test_full_prepare_generate_preview_download_bundle(pair, options, stem, ext):
    client = _client()
    prefix = f"/api/migration/{pair}"
    src = _src()

    prep = client.post(
        f"{prefix}/design/prepare",
        json={"source": src, "options": options, "planning_scope": "full"},
    )
    assert prep.status_code == 200
    body = prep.get_json()
    assert body["success"] is True
    draft = body["draft"]
    ready = [
        row["key"]
        for row in draft["configuration"]
        if row["render_disposition"] in {"CREATE", "CONFIGURE"} and not row["blockers"]
    ]
    assert ready

    gen = client.post(
        f"{prefix}/design/generate",
        json={
            "source": src,
            "options": options,
            "planning_scope": "full",
            "draft_digest": draft["digest"],
            "selected_groups": ready,
        },
    )
    assert gen.status_code == 200
    gen_body = gen.get_json()
    artifact = gen_body["artifact"]
    assert gen_body["command_count"] > 0

    preview = client.post(
        f"{prefix}/command-preview",
        json={"source": src, "artifact": artifact},
    )
    assert preview.status_code == 200
    assert preview.get_json()["command_sha256"] == gen_body["command_sha256"]

    cmds = client.post(
        f"{prefix}/commands",
        json={"source": src, "artifact": artifact},
    )
    assert cmds.status_code == 200
    assert ext in cmds.headers["Content-Disposition"]

    bundle = client.post(
        f"{prefix}/bundle",
        json={"source": src, "artifact": artifact},
    )
    assert bundle.status_code == 200
    with zipfile.ZipFile(io.BytesIO(bundle.data)) as zf:
        names = set(zf.namelist())
        assert "source_inventory.xlsx" in names
        assert any(name.startswith(stem) and name.endswith(ext) for name in names)


@pytest.mark.parametrize("pair,options,stem,ext", PAIRS)
def test_rejects_target_fields_and_tampered_requests(pair, options, stem, ext):
    client = _client()
    prefix = f"/api/migration/{pair}"
    src = _src()

    bad_target = client.post(
        f"{prefix}/design/prepare",
        json={"source": src, "options": options, "target_source": "hostname fg"},
    )
    assert bad_target.status_code == 400

    bad_scope = client.post(
        f"{prefix}/design/prepare",
        json={"source": src, "options": options, "planning_scope": "bogus"},
    )
    assert bad_scope.status_code == 400

    direct_dl = client.post(
        f"{prefix}/commands",
        json={"source": src, "options": options},
    )
    assert direct_dl.status_code == 409

    prep = client.post(f"{prefix}/design/prepare", json={"source": src, "options": options})
    assert prep.status_code == 200
    draft = prep.get_json()["draft"]
    stale = client.post(
        f"{prefix}/design/generate",
        json={
            "source": src,
            "options": options,
            "draft_digest": "wrong",
            "selected_groups": [draft["configuration"][0]["key"]],
        },
    )
    assert stale.status_code == 409


def test_cross_target_cache_isolation_same_session():
    client = _client()
    src = _src()
    fg_prep = client.post(
        "/api/migration/cisco_asa_to_fortigate/design/prepare",
        json={"source": src, "options": {}},
    )
    pa_prep = client.post(
        "/api/migration/cisco_asa_to_palo_alto/design/prepare",
        json={"source": src, "options": {}},
    )
    assert fg_prep.status_code == 200
    assert pa_prep.status_code == 200
    assert fg_prep.get_json()["draft"]["pair_id"] == "cisco_asa_to_fortigate"
    assert pa_prep.get_json()["draft"]["pair_id"] == "cisco_asa_to_palo_alto"
    assert fg_prep.get_json()["draft"]["digest"] != pa_prep.get_json()["draft"]["digest"]


def test_migration_pairs_reports_asa_offline_only():
    client = _client()
    resp = client.get("/api/migration/pairs")
    assert resp.status_code == 200
    pairs = {row["pair_id"]: row for row in resp.get_json()["pairs"]}
    for pair_id in ("cisco_asa_to_fortigate", "cisco_asa_to_palo_alto"):
        assert pair_id in pairs
        assert pairs[pair_id]["destination_aware_available"] is False
        assert pairs[pair_id]["deployment_available"] is False
        assert pairs[pair_id]["export_available"] is True
