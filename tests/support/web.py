"""Shared Flask app/client factories and migration workflow helpers for web tests."""

from __future__ import annotations

import io
import json

from fwmigrate.web import create_app


TARGET = b'''<config><devices><entry name="fw" serial="012345678901">
<network><interface><ethernet><entry name="ethernet1/1"><layer3/></entry>
<entry name="ethernet1/2"><layer3/></entry></ethernet></interface></network>
<vsys><entry name="vsys1"/></vsys></entry></devices></config>'''


def make_app(**config_overrides):
    """Create a Flask test app with TESTING=True and optional config overrides."""
    config = {"TESTING": True, **config_overrides}
    return create_app(config)


def make_client(**config_overrides):
    """Create a Flask test client with TESTING=True and optional config overrides."""
    return make_app(**config_overrides).test_client()


def approved_payload(client, payload, *, configuration=True):
    """Run preview + design/prepare + design/approve for Fortigate -> Palo Alto tests."""
    payload = dict(payload)
    mapping = payload.pop("mapping", {})
    if "target_source" not in payload:
        target = client.post(
            "/api/preview",
            data={"source_vendor": "palo_alto", "file": (io.BytesIO(TARGET), "destination.xml")},
        )
        assert target.status_code == 200, target.get_json()
        payload["target_source"] = target.get_json()["source_evidence"]
    prepared = client.post("/api/migration/design/prepare", json=payload)
    assert prepared.status_code == 200, prepared.get_json()
    data = prepared.get_json()
    overrides = {}
    for row in data["draft"]["decisions"]:
        vdom, kind, name, field = (
            row[key] for key in ("source_vdom", "source_kind", "source_name", "target_field")
        )
        values = (
            mapping.get("vdoms", {}).get(vdom, {})
            if kind == "vdom"
            else mapping.get(
                "zones" if kind == "zone" and "zones" in mapping else "interfaces", {}
            )
            .get(vdom, {})
            .get(name, {})
        )
        if values.get(field):
            overrides[row["decision_key"]] = values[field]
    payload["decision_document"] = data["decision_document"]
    if overrides:
        payload["draft_overrides"] = overrides
        prepared = client.post("/api/migration/design/prepare", json=payload)
        assert prepared.status_code == 200, prepared.get_json()
        data = prepared.get_json()
        payload["decision_document"] = data["decision_document"]
    draft = data["draft"]
    rows = {row["decision_key"]: row for row in draft["decisions"]}
    if configuration:
        rows.update({row["group_key"]: row for row in draft["configuration"]})
    selected = {
        key
        for key, row in rows.items()
        if row["status"] == "READY" and (configuration or row.get("target_field") == "vsys")
    }
    while True:
        eligible = {
            key
            for key in selected
            if all(
                parent in selected or rows.get(parent, {}).get("approved")
                for parent in rows[key]["dependencies"]
            )
        }
        if eligible == selected:
            break
        selected = eligible
    assert selected, draft
    response = client.post(
        "/api/migration/design/approve",
        json={
            **payload,
            "draft": draft,
            "draft_digest": draft["digest"],
            "selected_groups": sorted(selected),
        },
    )
    assert response.status_code == 200, response.get_json()
    return {**payload, "decision_document": response.get_json()["decision_document"]}


def approved_migrate(client, *, json):
    """Approve and execute a FortiGate -> Palo Alto migration request."""
    return client.post("/api/migrate", json=approved_payload(client, json))


DESIGN_TARGET = '''<config><devices><entry name="fw"><network><interface><ethernet>
<entry name="ethernet1/1"><layer3/></entry></ethernet></interface></network>
<vsys><entry name="vsys1"/></vsys></entry></devices></config>'''

DESIGN_SOURCE = '''config system interface
    edit "port1"
        set type physical
        set ip 192.0.2.1 255.255.255.0
    next
    edit "vlan10"
        set interface "port1"
        set vlanid 10
        set ip 198.51.100.1 255.255.255.0
    next
end
config firewall address
    edit "net"
        set subnet 192.0.2.0 255.255.255.0
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 192.0.2.254
        set device "port1"
    next
end
'''


def setup(target=DESIGN_TARGET, role="DESTINATION", source=DESIGN_SOURCE):
    """Create preview-initialized payload and local test client for migration design tests."""
    client = make_client(WEB_MODE="local", WORKSPACE_SIGNING_KEY="d" * 32)

    def upload(text, vendor, name):
        result = client.post(
            "/api/preview",
            data={"source_vendor": vendor, "file": (io.BytesIO(text.encode()), name)},
            content_type="multipart/form-data",
        )
        assert result.status_code == 200, result.get_json()
        return result.get_json()["source_evidence"]

    payload = {"source": upload(source, "fortigate", "source.conf")}
    if target is not None:
        payload.update(target_source=upload(target, "palo_alto", "target.xml"), reference_role=role)
    return client, payload


def prepare(client, payload):
    """Call /api/migration/design/prepare and return parsed JSON plus updated payload."""
    response = client.post("/api/migration/design/prepare", json=payload)
    assert response.status_code == 200, response.get_json()
    data = response.get_json()
    return data, {**payload, "decision_document": data["decision_document"]}


def approve(client, payload, data, groups=None):
    """Approve READY design decisions/configuration groups via /api/migration/design/approve."""
    draft = data["draft"]
    keys = (
        groups
        if groups is not None
        else [row["decision_key"] for row in draft["decisions"] if row["status"] == "READY"]
        + [row["group_key"] for row in draft["configuration"] if row["status"] == "READY"]
    )
    return client.post(
        "/api/migration/design/approve",
        json={**payload, "draft": draft, "draft_digest": draft["digest"], "selected_groups": keys},
    )


def prepare_offline(client, payload):
    """Prepare using the source-only workspace contract, without a decision document."""
    inputs = {**payload, "workflow_mode": "OFFLINE_EXPORT",
              "workspace_review": True, "compact_review": True}
    response = client.post("/api/migration/design/prepare", json=inputs)
    assert response.status_code == 200, response.get_json()
    return response.get_json(), inputs


def offline_generation_request(payload, data, groups=None):
    """Submit explicit current review groups rather than an intermediate approval."""
    draft = data["draft"]
    keys = groups if groups is not None else (
        [row["decision_key"] for row in draft["decisions"] if row["status"] == "READY"]
        + [row["group_key"] for row in draft["configuration"] if row["status"] == "READY"]
    )
    return {**payload, "draft_digest": draft["digest"], "selected_groups": keys}


def generate_offline(client, payload, data, groups=None):
    return client.post("/api/migration/design/generate",
                       json=offline_generation_request(payload, data, groups))


def cp_sample_bundle_text() -> str:
    """Return synthetic Check Point R81 export JSON used across Check Point web tests."""
    return json.dumps(
        {
            "format": "checkpoint-export-v1",
            "api-version": "1.8.1",
            "responses": [
                {
                    "command": "show-packages",
                    "data": {
                        "objects": [
                            {
                                "uid": "pkg-1",
                                "name": "Standard",
                                "access-layers": [{"uid": "layer-1", "name": "Network"}],
                            }
                        ]
                    },
                },
                {
                    "command": "show-hosts",
                    "data": {
                        "objects": [
                            {"uid": "h-1", "name": "App_Host", "ipv4-address": "10.10.10.5"},
                            {"uid": "h-2", "name": "Pub_VIP", "ipv4-address": "203.0.113.5"},
                        ]
                    },
                },
                {
                    "command": "show-networks",
                    "data": {
                        "objects": [
                            {
                                "uid": "n-1",
                                "name": "Corp_LAN",
                                "subnet4": "10.10.0.0",
                                "mask-length4": 16,
                            },
                        ]
                    },
                },
                {
                    "command": "show-services-tcp",
                    "data": {"objects": [{"uid": "s-1", "name": "App_TCP", "port": "9000"}]},
                },
                {
                    "command": "show-access-rulebase",
                    "package": "Standard",
                    "layer": "Network",
                    "data": {
                        "rulebase": [
                            {
                                "uid": "r-1",
                                "rule-number": 1,
                                "name": "Allow_Corp",
                                "enabled": True,
                                "source": [{"uid": "n-1", "name": "Corp_LAN"}],
                                "destination": [{"uid": "h-1", "name": "App_Host"}],
                                "service": [{"uid": "s-1", "name": "App_TCP"}],
                                "action": {"name": "Accept"},
                            }
                        ]
                    },
                },
                {
                    "command": "show-nat-rulebase",
                    "package": "Standard",
                    "data": {
                        "rulebase": [
                            {
                                "uid": "nat-1",
                                "rule-number": 1,
                                "name": "DNAT_App",
                                "enabled": True,
                                "method": "static",
                                "original-source": [{"name": "Any"}],
                                "original-destination": [{"uid": "h-2", "name": "Pub_VIP"}],
                                "translated-destination": [{"uid": "h-1", "name": "App_Host"}],
                            }
                        ]
                    },
                },
                {
                    "command": "gaia/cli",
                    "gateway": "cp-gw1",
                    "data": {
                        "cli_text": "\n".join(
                            [
                                "set interface eth0 ipv4-address 10.10.0.1 mask-length 16",
                                "set interface eth0 state on",
                            ]
                        )
                    },
                },
            ],
            "collection_completeness": {
                "show-hosts": {
                    "command": "show-hosts",
                    "status": "SUCCESS_WITH_DATA",
                    "complete": True,
                }
            },
        }
    )


def complete_checkpoint_scope(bundle: dict) -> dict:
    """Give a synthetic single-layer policy explicit installation and collection evidence."""
    gateway = {"uid": "gw-1", "name": "cp-gw1", "type": "simple-gateway"}
    responses = bundle["responses"]
    responses.append({"command": "show-gateways-and-servers", "data": {"objects": [gateway]}})
    layer = {"uid": "layer-1", "name": "Network", "type": "access-layer", "implicit-cleanup-action": "drop"}
    responses.append({"command": "show-access-layers", "data": {"objects": [layer]}})
    for response in responses:
        data = response["data"]
        if response["command"] == "show-packages":
            data["objects"][0]["installation-targets"] = [gateway]
        if response["command"] == "show-access-rulebase":
            data.update({"uid": "layer-1", "name": "Network", "implicit-cleanup-action": "drop"})
        for rule in data.get("rulebase", []):
            rule["install-on"] = [gateway]
    present = {response["command"] for response in responses}
    for command in (
        "show-address-ranges", "show-groups", "show-groups-with-exclusion",
        "show-services-udp", "show-services-sctp", "show-services-icmp", "show-services-icmp6",
        "show-services-other", "show-services-citrix-tcp", "show-services-dce-rpc", "show-services-rpc",
        "show-services-gtp", "show-services-compound-tcp", "show-service-groups",
        "show-simple-gateways", "show-simple-clusters",
    ):
        if command not in present:
            responses.append({"command": command, "data": {"objects": []}})
    return bundle
