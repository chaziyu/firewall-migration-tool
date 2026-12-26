"""Parameterized offline workflow tests for Cisco ASA -> FortiGate and PAN-OS 11.1."""

from __future__ import annotations

import copy
import time
from unittest.mock import patch

import pytest

from fwmigrate.conversion.asa_offline import VALID_PLANNING_SCOPES
from fwmigrate.conversion.cisco_asa_to_fortigate import (
    application as fg_app,
    converter as fg_conv,
)
from fwmigrate.conversion.cisco_asa_to_palo_alto import (
    application as pa_app,
    converter as pa_conv,
)
from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source

SINGLE_ASA = """\
hostname asa-offline-test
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
object network WEB_SRV
 host 10.1.0.10
object service SVC_WEB
 service tcp destination eq 443
object-group network GRP_SERVERS
 network-object object WEB_SRV
object-group service GRP_WEB
 service-object object SVC_WEB
access-list INSIDE_IN extended permit tcp object LAN_NET any eq 443
access-group INSIDE_IN in interface inside
route outside 0.0.0.0 0.0.0.0 203.0.113.254 1
"""

MULTI_CTX_ASA = """\
mode multiple
admin-context admin
context admin
 config-url disk0:/admin.cfg
 allocate-interface GigabitEthernet0/0 mgmt
context tenant-a
 config-url disk0:/tenant-a.cfg
 allocate-interface GigabitEthernet0/1 inside
 allocate-interface GigabitEthernet0/2 outside
"""

PAIRS = [
    pytest.param(
        fg_app,
        fg_conv,
        {"interface_mapping": {"inside": "port1", "outside": "port2"}},
        "cisco_asa_to_fortigate",
        "fortigate_config.conf",
        id="fortigate",
    ),
    pytest.param(
        pa_app,
        pa_conv,
        {
            "interface_mapping": {"inside": "ethernet1/1", "outside": "ethernet1/2"},
            "zone_mapping": {"inside": "trust", "outside": "untrust"},
        },
        "cisco_asa_to_palo_alto",
        "palo_alto_config.set",
        id="palo_alto",
    ),
]


def _ready_keys(prepared: dict) -> list[str]:
    return [
        row["key"]
        for row in prepared["draft"]["configuration"]
        if row["render_disposition"] in {"CREATE", "CONFIGURE"} and not row["blockers"]
    ]


@pytest.mark.parametrize("app,conv,opts,pair_id,filename", PAIRS)
@pytest.mark.parametrize("scope", sorted(VALID_PLANNING_SCOPES))
def test_all_planning_scopes_prepare_and_generate(app, conv, opts, pair_id, filename, scope):
    analysis = extract_cisco_asa_source(SINGLE_ASA)
    digest = f"src-{pair_id}-{scope}"
    prepared = app.prepare_design(analysis, opts, digest, planning_scope=scope)
    draft = prepared["draft"]

    assert draft["pair_id"] == pair_id
    assert draft["planning_scope"] == scope
    assert draft["source_digest"] == digest
    assert draft["workflow_mode"] == "OFFLINE_EXPORT"
    assert draft["destination_verified"] is False
    assert draft["deployment_available"] is False

    # Preparing again with the same inputs produces identical digest.
    prepared_again = app.prepare_design(analysis, opts, digest, planning_scope=scope)
    assert prepared_again["draft"]["digest"] == draft["digest"]

    ready = _ready_keys(prepared)
    assert ready, f"Expected ready items for scope={scope}"
    artifact = app.generate_design(prepared, digest, draft["digest"], ready)
    verified = app.verify_export_artifact(artifact)
    assert verified["command_count"] > 0
    assert verified["deployment_available"] is False
    assert verified["destination_verified"] is False
    if scope != "full":
        assert verified["is_partial"] is True
        assert verified["report"]["plan_status"] == "PARTIAL"


@pytest.mark.parametrize("app,conv,opts,pair_id,filename", PAIRS)
def test_unknown_scope_rejected(app, conv, opts, pair_id, filename):
    analysis = extract_cisco_asa_source(SINGLE_ASA)
    with pytest.raises(ValueError, match="Unsupported planning_scope"):
        app.prepare_design(analysis, opts, "src-bad-scope", planning_scope="invalid_scope")


@pytest.mark.parametrize("app,conv,opts,pair_id,filename", PAIRS)
def test_isolated_scope_skips_unrelated_planners(app, conv, opts, pair_id, filename):
    analysis = extract_cisco_asa_source(SINGLE_ASA)
    with (
        patch.object(conv, "plan_topology", side_effect=AssertionError("topology should not run")),
        patch.object(conv, "plan_nat", side_effect=AssertionError("nat should not run")),
        patch.object(conv, "plan_vpn", side_effect=AssertionError("vpn should not run")),
        patch.object(conv, "plan_routes", side_effect=AssertionError("routes should not run")),
        patch.object(conv, "plan_schedules", side_effect=AssertionError("schedules should not run")),
    ):
        prepared = app.prepare_design(analysis, opts, "src-isolated", planning_scope="addresses")
    assert prepared["draft"]["planning_scope"] == "addresses"
    assert prepared["draft"]["configuration"]


def test_prepare_never_renders_and_generate_renders_once():
    analysis = extract_cisco_asa_source(SINGLE_ASA)
    fg_opts = {"interface_mapping": {"inside": "port1", "outside": "port2"}}
    with patch.object(fg_app.workflow, "render_fortigate_cli", wraps=fg_app.workflow.render_fortigate_cli) as spy:
        prepared = fg_app.prepare_design(analysis, fg_opts, "src-render-count")
        assert spy.call_count == 0
        ready = _ready_keys(prepared)
        fg_app.generate_design(prepared, "src-render-count", prepared["draft"]["digest"], ready)
        assert spy.call_count == 1


@pytest.mark.parametrize("app,conv,opts,pair_id,filename", PAIRS)
def test_selection_and_artifact_tampering_fail_closed(app, conv, opts, pair_id, filename):
    analysis = extract_cisco_asa_source(SINGLE_ASA)
    digest = "src-tamper"
    prepared = app.prepare_design(analysis, opts, digest)
    draft = prepared["draft"]
    ready = _ready_keys(prepared)

    with pytest.raises(ValueError):
        app.generate_design(prepared, digest, "stale-digest", ready)
    with pytest.raises(ValueError):
        app.generate_design(prepared, "wrong-source", draft["digest"], ready)
    with pytest.raises(ValueError):
        app.generate_design(prepared, digest, draft["digest"], [])
    with pytest.raises(ValueError):
        app.generate_design(prepared, digest, draft["digest"], [ready[0], ready[0]])
    with pytest.raises(ValueError):
        app.generate_design(prepared, digest, draft["digest"], ["unknown-item-id"])

    artifact = app.generate_design(prepared, digest, draft["digest"], ready)
    tampered_cmd = copy.deepcopy(artifact)
    tampered_cmd["commands"].append("# injected")
    with pytest.raises(ValueError):
        app.verify_export_artifact(tampered_cmd)

    expired = copy.deepcopy(artifact)
    expired["expires_at"] = time.time() - 10
    with pytest.raises(ValueError):
        app.verify_export_artifact(expired)


def test_cross_pair_artifact_rejected():
    analysis = extract_cisco_asa_source(SINGLE_ASA)
    fg_prep = fg_app.prepare_design(analysis, {"interface_mapping": {"inside": "port1", "outside": "port2"}}, "src-x")
    fg_art = fg_app.generate_design(fg_prep, "src-x", fg_prep["draft"]["digest"], _ready_keys(fg_prep))
    with pytest.raises(ValueError):
        pa_app.verify_export_artifact(fg_art)


@pytest.mark.parametrize("app,conv,opts,pair_id,filename", PAIRS)
def test_multi_context_requires_explicit_selection(app, conv, opts, pair_id, filename):
    analysis = extract_cisco_asa_source(MULTI_CTX_ASA)
    prepared = app.prepare_design(analysis, opts, "src-multi")
    draft = prepared["draft"]
    assert draft["scope_blocked"] is True
    assert sorted(draft["available_contexts"]) == ["admin", "tenant-a"]
    assert any(d["code"] == "SOURCE_CONTEXT_REQUIRED" for d in draft["decisions"])
