"""Unified /api/conversion REST API tests across all six supported pairs."""

from __future__ import annotations

import json
import io
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from fwmigrate.web import create_app
from tests.conversion.checkpoint_to_fortigate.test_conversion import _cp_bundle
from tests.support.web import complete_checkpoint_scope

FIXTURES = Path(__file__).parents[1] / "fixtures"

SAMPLE_ASA = """\
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 192.0.2.1 255.255.255.0
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.10.10.1 255.255.255.0
!
object network WEB_SRV
 host 10.10.10.20
!
access-list OUTSIDE_IN extended permit tcp any object WEB_SRV eq 443
access-group OUTSIDE_IN in interface outside
"""


@pytest.fixture
def client():
    return create_app({"TESTING": True, "WEB_MODE": "local"}).test_client()


def test_pairs_discovery_and_retired_routes_return_404(client):
    resp = client.get("/api/conversion/pairs")
    assert resp.status_code == 200
    pairs = resp.get_json()["pairs"]
    pair_ids = [p["pair_id"] for p in pairs]
    assert pair_ids == sorted(pair_ids)
    assert set(pair_ids) == {
        "fortigate_to_palo_alto",
        "palo_alto_to_fortigate",
        "cisco_asa_to_fortigate",
        "cisco_asa_to_palo_alto",
        "checkpoint_to_fortigate",
        "checkpoint_to_palo_alto",
    }
    for retired in (
        "/api/migration/design/prepare",
        "/api/migration/design/generate",
        "/api/migration/cisco_asa_to_fortigate/design/prepare",
        "/api/migration/cisco_asa_to_palo_alto/design/prepare",
        "/api/migration/checkpoint_to_fortigate/design/prepare",
        "/api/migration/checkpoint_to_palo_alto/design/prepare",
        "/api/migration/pairs",
    ):
        assert client.post(retired, json={}).status_code == 404
        assert client.get(retired).status_code == 404


def test_conversion_rejects_missing_or_invalid_source(client):
    r = client.post("/api/conversion", json={"pair": "fortigate_to_palo_alto", "scope": "full"})
    assert r.status_code == 400
    assert r.get_json()["success"] is False


def test_complete_retained_cli_exceeds_old_preview_limit(client):
    source = "config firewall address\n" + "".join(
        f'    edit "host-{i}"\n        set subnet 10.0.{i // 256}.{i % 256} 255.255.255.255\n    next\n'
        for i in range(700)
    ) + "end\n"
    response = client.post("/api/conversion", json={
        "source": {"vendor": "fortigate", "source_text": source},
        "pair": "fortigate_to_palo_alto", "scope": "addresses",
        "options": {'["root","vdom","root","vsys"]': "vsys1"},
    })
    assert response.status_code == 201
    result = response.get_json()
    cli = client.get(f"/api/conversion/{result['conversion_id']}/cli?revision=1").get_json()
    assert len(cli["commands"]) == result["output"]["command_count"] == 700
    assert any("host-699" in line for line in cli["commands"])


@pytest.mark.parametrize(
    "pair,source_fn,options",
    [
        (
            "fortigate_to_palo_alto",
            lambda: {
                "vendor": "fortigate",
                "source_text": (FIXTURES / "fortigate" / "palo_alto_mvp.conf").read_text(encoding="utf-8"),
                "source_name": "palo_alto_mvp.conf",
            },
            {
                json.dumps(["root", "vdom", "root", "vsys"], separators=(",", ":")): "vsys1",
                json.dumps(["root", "vdom", "root", "virtual_router"], separators=(",", ":")): "default",
                json.dumps(["root", "interface", "lan", "target_interface"], separators=(",", ":")): "ethernet1/1",
                json.dumps(["root", "interface", "lan", "target_zone"], separators=(",", ":")): "trust",
                json.dumps(["root", "interface", "wan", "target_interface"], separators=(",", ":")): "ethernet1/2",
                json.dumps(["root", "interface", "wan", "target_zone"], separators=(",", ":")): "untrust",
            },
        ),
        (
            "palo_alto_to_fortigate",
            lambda: {
                "vendor": "palo_alto",
                "source_text": (FIXTURES / "palo_alto" / "fortigate_conversion.xml").read_text(encoding="utf-8"),
                "source_name": "fortigate_conversion.xml",
            },
            {},
        ),
        (
            "cisco_asa_to_fortigate",
            lambda: {"vendor": "cisco_asa", "source_text": SAMPLE_ASA, "source_name": "asa.cfg"},
            {"interface_mapping": {"inside": "port1", "outside": "port2"}},
        ),
        (
            "cisco_asa_to_palo_alto",
            lambda: {"vendor": "cisco_asa", "source_text": SAMPLE_ASA, "source_name": "asa.cfg"},
            {
                "interface_mapping": {"inside": "ethernet1/1", "outside": "ethernet1/2"},
                "zone_mapping": {"inside": "trust", "outside": "untrust"},
            },
        ),
        (
            "checkpoint_to_fortigate",
            lambda: {"vendor": "checkpoint", "source_text": json.dumps(complete_checkpoint_scope(_cp_bundle())), "source_name": "cp.json"},
            {
                "policy_package": "Standard",
                "access_layer": "Network",
                "target_vdom": "root",
                "interface_mapping": {"eth0": "port1", "eth1": "port2"},
                "zone_mapping": {"eth0": "trust", "eth1": "untrust"},
            },
        ),
        (
            "checkpoint_to_palo_alto",
            lambda: {"vendor": "checkpoint", "source_text": json.dumps(complete_checkpoint_scope(_cp_bundle())), "source_name": "cp.json"},
            {
                "policy_package": "Standard",
                "access_layer": "Network",
                "target_vsys": "vsys1",
                "interface_mapping": {"eth0": "ethernet1/1", "eth1": "ethernet1/2"},
                "zone_mapping": {"eth0": "trust", "eth1": "untrust"},
            },
        ),
    ],
)
def test_unified_conversion_lifecycle_across_all_six_pairs(client, pair, source_fn, options):
    src = source_fn()
    r_start = client.post(
        "/api/conversion",
        json={"source": src, "pair": pair, "scope": "full", "options": options},
    )
    assert r_start.status_code == 201, r_start.get_data(as_text=True)
    data = r_start.get_json()
    cid = data["conversion_id"]
    rev = data["revision"]
    assert rev == 1
    assert data["output"]["offline_candidate"] is True
    assert data["output"]["destination_verified"] is False
    assert data["output"]["command_count"] > 0
    assert "preview_lines" not in data["output"]
    assert "selected_keys" not in data
    assert all("selectable" not in item for item in data["items"])

    # Retired input fields are rejected, not silently accepted or aliased.
    for field, value in (("target_settings", {}), ("mappings", {}), ("selected_keys", [])):
        assert client.post("/api/conversion", json={"source": src, "pair": pair, field: value}).status_code == 400
        assert client.patch(f"/api/conversion/{cid}", json={"revision": rev, field: value}).status_code == 400
    for invalid in ([], "", 0, False):
        assert client.patch(f"/api/conversion/{cid}", json={"revision": rev, "options": invalid}).status_code == 400

    # GET result matches current revision
    r_get = client.get(f"/api/conversion/{cid}/result")
    assert r_get.status_code == 200
    assert r_get.get_json()["revision"] == rev

    # Export requires exact revision
    assert client.get(f"/api/conversion/{cid}/export?format=commands").status_code == 400
    assert client.get(f"/api/conversion/{cid}/export?revision={rev + 5}&format=commands").status_code == 409
    r_exp = client.get(f"/api/conversion/{cid}/export?revision={rev}&format=commands")
    assert r_exp.status_code == 200
    assert r_exp.data
    engine = client.application.extensions["conversion_engine"]
    with patch.object(engine, "_execute_run", side_effect=AssertionError("Unexpected conversion")):
        assert client.get(f"/api/conversion/{cid}/cli").status_code == 400
        assert client.get(f"/api/conversion/{cid}/cli?revision={rev + 1}").status_code == 409
        cli = client.get(f"/api/conversion/{cid}/cli?revision={rev}").get_json()
        assert (cli["conversion_id"], cli["revision"]) == (cid, rev)
        assert len(cli["commands"]) == data["output"]["command_count"]
        assert r_exp.data in ("\n".join(cli["commands"]).encode(), ("\n".join(cli["commands"]) + "\n").encode())
        bundle = client.get(f"/api/conversion/{cid}/export?revision={rev}&format=bundle")
        assert bundle.status_code == 200
        with zipfile.ZipFile(io.BytesIO(bundle.data)) as archive:
            assert archive.namelist() == [data["output"]["filename"], "conversion_report.json"]
            assert archive.read(data["output"]["filename"]) == r_exp.data
            assert json.loads(archive.read("conversion_report.json"))["revision"] == rev
        other = client.application.test_client()
        assert other.get(f"/api/conversion/{cid}/cli?revision={rev}").status_code == 404

    # Stale PATCH is rejected
    assert client.patch(f"/api/conversion/{cid}", json={"revision": rev + 99, "scope": "objects"}).status_code == 409

    # Valid PATCH increments revision
    r_patch = client.patch(f"/api/conversion/{cid}", json={"revision": rev, "scope": "objects"})
    assert r_patch.status_code == 200
    assert r_patch.get_json()["revision"] == rev + 1
    assert client.get(f"/api/conversion/{cid}/export?revision={rev}&format=commands").status_code == 409

    # DELETE releases session
    assert client.delete(f"/api/conversion/{cid}").status_code == 200
    assert client.get(f"/api/conversion/{cid}/result").status_code == 404
