"""Shared FastAPI app/client factories and migration workflow helpers for web tests."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from fwmigrate.web_asgi import create_asgi_app


def make_app(**config_overrides):
    """Create a FastAPI test app with TESTING=True and optional config overrides."""
    config = {"TESTING": True, **config_overrides}
    return create_asgi_app(config=config)


def make_client(**config_overrides):
    """Create a native FastAPI TestClient bound to loopback."""
    return TestClient(
        make_app(**config_overrides),
        base_url="http://127.0.0.1:5000",
        client=("127.0.0.1", 50000),
    )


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
