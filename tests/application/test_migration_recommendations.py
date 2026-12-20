from __future__ import annotations

from flask import Flask

from fwmigrate.application.migration.recommendations import (
    apply_vendor_auto_fill_defaults,
    expand_disposition_selection,
    resolve_conversion_status,
    sanitize_zone_name,
    suggest_interface_name,
)
from fwmigrate.web_api.migration_pairs import register_migration_pair_routes


def test_suggest_interface_name_is_unique_and_vendor_formatted() -> None:
    used: set[str] = set()
    assert suggest_interface_name("palo_alto", "port1", 0, used) == "ethernet1/1"
    assert suggest_interface_name("palo_alto", "port1", 1, used) == "ethernet1/2"
    assert suggest_interface_name("fortigate", "ethernet1/3", 0, set()) == "port3"
    assert suggest_interface_name("juniper_srx", "port1", 0, set()) == "ge-0/0/0"
    assert suggest_interface_name("cisco_asa", "port2", 0, set()) == "GigabitEthernet0/1"


def test_sanitize_zone_name_enforces_safe_identifier() -> None:
    assert sanitize_zone_name("  trust zone! ", 0) == "trust_zone"
    assert sanitize_zone_name("___", 2) == "zone_3"
    assert len(sanitize_zone_name("a" * 80, 0)) == 63


def test_apply_vendor_auto_fill_defaults_populates_roles() -> None:
    fields = [
        {"key": "interfaces.wan1.interface", "label": "wan1 (target interface)", "sourceName": "wan1", "fieldRole": "target_interface", "value": ""},
        {"key": "interfaces.wan1.zone", "label": "wan1 (target zone)", "sourceName": "wan1", "fieldRole": "target_zone", "value": ""},
        {"key": "interfaces.wan1.security_level", "label": "wan1 (security level)", "sourceName": "wan1", "fieldRole": "security_level", "value": ""},
        {"key": "interfaces.lan.security_level", "label": "lan (security level)", "sourceName": "lan", "fieldRole": "security_level", "value": ""},
        {"key": "vdom", "label": "VDOM", "value": ""},
    ]
    out = apply_vendor_auto_fill_defaults("fortigate_to_cisco_asa", fields)
    assert out[0]["value"] == "GigabitEthernet0/0"
    assert out[0]["autoFilled"] is True
    assert out[1]["value"] == "wan1"
    assert out[2]["value"] == "0"
    assert out[3]["value"] == "100"
    assert out[4]["value"] == "root"


def test_expand_disposition_selection_respects_dependencies_and_groups() -> None:
    items = [
        {"key": "addr1", "dependencies": [], "render_disposition": "CREATE", "blockers": []},
        {"key": "pol1", "dependencies": ["addr1"], "render_disposition": "CREATE", "blockers": [], "approval_group": "g1"},
        {"key": "pol2", "dependencies": [], "render_disposition": "CREATE", "blockers": [], "approval_group": "g1"},
        {"key": "blocked_dep", "dependencies": [], "render_disposition": "MANUAL", "blockers": ["missing"]},
        {"key": "pol3", "dependencies": ["blocked_dep"], "render_disposition": "CREATE", "blockers": []},
    ]
    assert expand_disposition_selection(items) == ["addr1", "pol1", "pol2"]


def test_resolve_conversion_status() -> None:
    assert resolve_conversion_status("READY", 3, 0) == ("READY", "Candidate generated — device validation pending")
    assert resolve_conversion_status("READY", 2, 1) == ("PARTIAL", "Partial candidate — review exclusions")
    assert resolve_conversion_status("READY_NO_CHANGES", 0, 0) == ("NO_CHANGES", "No exportable changes")


def test_recommendations_http_endpoints() -> None:
    app = Flask(__name__)
    register_migration_pair_routes(app)
    client = app.test_client()

    resp = client.post(
        "/api/migration/recommendations",
        json={
            "pair_id": "fortigate_to_palo_alto",
            "fields": [
                {"key": "zone:DMZ Zone", "label": "DMZ Zone", "sourceName": "DMZ Zone", "fieldRole": "target_zone", "value": ""},
            ],
        },
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["success"] is True
    assert body["fields"][0]["value"] == "DMZ_Zone"
    assert body["fields"][0]["autoFilled"] is True

    status_resp = client.post(
        "/api/migration/status",
        json={"plan_status": "READY", "converted_total": 1, "excluded_count": 1},
    )
    assert status_resp.status_code == 200
    assert status_resp.get_json()["status"] == "PARTIAL"

def test_ambiguous_scope_is_not_automatically_selected() -> None:
    fields = [{"key": "source_vdom", "label": "Source VDOM", "value": "", "choices": ["root", "tenant"]}]
    assert apply_vendor_auto_fill_defaults("fortigate_to_palo_alto", fields)[0]["value"] == ""


def test_blocked_empty_plan_is_not_reported_as_no_changes() -> None:
    assert resolve_conversion_status("BLOCKED", 0, 0)[0] == "PARTIAL"
    assert resolve_conversion_status("READY_NO_CHANGES", 0, 1)[0] == "PARTIAL"
