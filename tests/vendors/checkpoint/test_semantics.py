"""Unit tests for Check Point Milestone 0 extraction, NAT reconciliation, and scoping."""

from __future__ import annotations

import json

from fwmigrate.vendors.checkpoint.derived import build_checkpoint_derived_views
from fwmigrate.vendors.checkpoint.models import (
    CheckPointCollectionDiagnostic,
    CollectionStatus,
)
from fwmigrate.vendors.checkpoint.source_report import CheckPointSourceReporter
from fwmigrate.vendors.checkpoint.transform import (
    build_scoped_view,
    resolve_layer_cleanup_action,
)


def _bundle(responses: list[dict], *, completeness: dict | None = None) -> str:
    payload = {
        "format": "checkpoint-export-v1",
        "api-version": "1.8.1",
        "responses": responses,
    }
    if completeness is not None:
        payload["collection_completeness"] = completeness
    return json.dumps(payload)


def test_extraction_preserves_new_typed_fields_and_root_layer_metadata():
    source = _bundle([
        {
            "command": "show-packages",
            "domain": "Corp",
            "domain_uid": "dom-1",
            "data": {
                "objects": [
                    {
                        "uid": "pkg-1",
                        "name": "Standard",
                        "type": "package",
                        "access": True,
                        "nat-policy": True,
                        "installation-targets": [{"uid": "gw-1", "name": "GW-A", "type": "simple-gateway"}],
                        "access-layers": [{"uid": "layer-1", "name": "Network", "type": "access-layer"}],
                    }
                ]
            },
        },
        {
            "command": "show-access-rulebase",
            "domain": "Corp",
            "domain_uid": "dom-1",
            "package": "Standard",
            "package_uid": "pkg-1",
            "data": {
                "uid": "layer-1",
                "name": "Network",
                "implicit-cleanup-action": "drop",
                "shared": False,
                "firewall": True,
                "applications-and-url-filtering": False,
                "add-default-rule": True,
                "rulebase": [
                    {
                        "uid": "rule-1",
                        "name": "Deny-Svc",
                        "type": "access-rule",
                        "rule-number": 1,
                        "source": [{"uid": "any", "name": "Any"}],
                        "destination": [{"uid": "any", "name": "Any"}],
                        "service": [{"uid": "svc-http", "name": "http"}],
                        "service-negate": True,
                        "content-negate": False,
                        "action": {"uid": "act-drop", "name": "Drop"},
                        "action-settings": {"enable-identity-captive-portal": False},
                        "install-on": [{"uid": "pt", "name": "Policy Targets"}],
                    }
                ],
            },
        },
        {
            "command": "show-dns-domains",
            "domain": "Corp",
            "domain_uid": "dom-1",
            "data": {
                "objects": [
                    {
                        "uid": "dns-1",
                        "name": ".example.com",
                        "type": "dns-domain",
                        "is-sub-domain": True,
                    }
                ]
            },
        },
        {
            "command": "show-times",
            "domain": "Corp",
            "domain_uid": "dom-1",
            "data": {
                "objects": [
                    {
                        "uid": "time-1",
                        "name": "Window-1",
                        "type": "time",
                        "start": {"date": "2026-01-01", "time": "08:00"},
                        "end": {"date": "2026-12-31", "time": "18:00"},
                        "start-now": False,
                        "end-never": False,
                    }
                ]
            },
        },
        {
            "command": "show-simple-gateways",
            "domain": "Corp",
            "domain_uid": "dom-1",
            "data": {
                "objects": [
                    {
                        "uid": "gw-1",
                        "name": "GW-A",
                        "type": "simple-gateway",
                        "interfaces": [
                            {
                                "name": "eth0",
                                "ipv4-address": "192.0.2.1",
                                "ipv4-mask-length": 24,
                                "interface-type": "ethernet",
                                "topology": "external",
                                "topology-settings": {"ip-address-behind-this-interface": "network defined by the interface ip and net mask"},
                                "anti-spoofing": True,
                                "anti-spoofing-settings": {"action": "prevent"},
                            }
                        ],
                    }
                ]
            },
        },
    ])

    result = CheckPointSourceReporter().analyze_source(source)
    pkg = result.config.policy_packages[0]
    assert pkg.access is True
    assert pkg.nat_policy is True
    assert pkg.installation_targets and pkg.installation_targets[0].uid == "gw-1"

    layer = result.config.access_layers[0]
    assert layer.implicit_cleanup_action == "drop"
    assert layer.firewall is True
    assert layer.shared is False
    assert layer.applications_and_url_filtering is False
    assert layer.add_default_rule is True
    assert resolve_layer_cleanup_action(layer).action == "drop"

    rule = result.config.access_rules[0]
    assert rule.service_negate is True
    assert rule.content_negate is False
    assert rule.action_settings == {"enable-identity-captive-portal": False}

    dns = result.config.dns_domains[0]
    assert dns.is_sub_domain is True

    time_obj = result.config.times[0]
    assert time_obj.start == {"date": "2026-01-01", "time": "08:00"}
    assert time_obj.end == {"date": "2026-12-31", "time": "18:00"}
    assert time_obj.start_now is False
    assert time_obj.end_never is False

    iface = result.config.gateways[0].interfaces[0]
    assert iface.ipv4_mask_length == 24
    assert iface.interface_type == "ethernet"
    assert iface.anti_spoofing is True
    assert iface.anti_spoofing_settings == {"action": "prevent"}
    assert iface.topology_settings is not None


def test_nat_rulebase_keeps_auto_generated_rows_and_reconciles_object_settings():
    source = _bundle([
        {
            "command": "show-hosts",
            "domain": "Corp",
            "domain_uid": "dom-1",
            "data": {
                "objects": [
                    {
                        "uid": "host-web",
                        "name": "WEB-INT",
                        "type": "host",
                        "ipv4-address": "10.20.20.10",
                        "nat-settings": {
                            "auto-rule": True,
                            "method": "static",
                            "ipv4-address": "203.0.113.10",
                        },
                    },
                    {
                        "uid": "host-pub",
                        "name": "WEB-PUB",
                        "type": "host",
                        "ipv4-address": "203.0.113.10",
                    },
                    {
                        "uid": "host-unreconciled",
                        "name": "ORPHAN-NAT",
                        "type": "host",
                        "ipv4-address": "10.20.20.99",
                        "nat-settings": {
                            "auto-rule": True,
                            "method": "hide",
                            "hide-behind": "gateway",
                        },
                    },
                ]
            },
        },
        {
            "command": "show-nat-rulebase",
            "domain": "Corp",
            "domain_uid": "dom-1",
            "package": "Standard",
            "package_uid": "pkg-1",
            "data": {
                "rulebase": [
                    {
                        "uid": "nat-manual-top",
                        "name": "No-NAT-VPN",
                        "type": "nat-rule",
                        "method": "static",
                        "original-source": [{"uid": "host-web", "name": "WEB-INT"}],
                        "original-destination": [{"uid": "any", "name": "Any"}],
                        "translated-source": [{"uid": "orig", "name": "Original"}],
                        "translated-destination": [{"uid": "orig", "name": "Original"}],
                        "install-on": [{"uid": "any", "name": "Any"}],
                    },
                    {
                        "uid": "nat-auto-fwd",
                        "name": "Auto-Static-Fwd",
                        "type": "nat-rule",
                        "auto-generated": True,
                        "method": "static",
                        "original-source": [{"uid": "host-web", "name": "WEB-INT"}],
                        "original-destination": [{"uid": "any", "name": "Any"}],
                        "translated-source": [{"uid": "host-pub", "name": "WEB-PUB"}],
                        "translated-destination": [{"uid": "orig", "name": "Original"}],
                        "install-on": [{"uid": "any", "name": "Any"}],
                    },
                    {
                        "uid": "nat-auto-rev",
                        "name": "Auto-Static-Rev",
                        "type": "automatic-nat-rule",
                        "automatic": True,
                        "method": "static",
                        "original-source": [{"uid": "any", "name": "Any"}],
                        "original-destination": [{"uid": "host-pub", "name": "WEB-PUB"}],
                        "translated-source": [{"uid": "orig", "name": "Original"}],
                        "translated-destination": [{"uid": "host-web", "name": "WEB-INT"}],
                        "install-on": [{"uid": "any", "name": "Any"}],
                    },
                    {
                        "uid": "nat-manual-bottom",
                        "name": "Manual-Bottom",
                        "type": "nat-rule",
                        "method": "hide",
                        "original-source": [{"uid": "any", "name": "Any"}],
                        "original-destination": [{"uid": "any", "name": "Any"}],
                        "translated-source": [{"uid": "host-pub", "name": "WEB-PUB"}],
                        "translated-destination": [{"uid": "orig", "name": "Original"}],
                        "install-on": [{"uid": "any", "name": "Any"}],
                    },
                ]
            },
        },
    ])

    result = CheckPointSourceReporter().analyze_source(source)
    assert [rule.uid for rule in result.config.nat_rules] == [
        "nat-manual-top",
        "nat-auto-fwd",
        "nat-auto-rev",
        "nat-manual-bottom",
    ]
    assert not any(rec.object_type == "automatic-nat-rule" for rec in result.source_inventory)

    nat_res = result.derived.nat
    effective_ids = [(v.source_kind, v.source_uid, v.effective_precedence) for v in nat_res.effective_views]
    assert effective_ids == [
        ("manual_rule", "nat-manual-top", 1),
        ("auto_generated_rule", "nat-auto-fwd", 2),
        ("auto_generated_rule", "nat-auto-rev", 3),
        ("manual_rule", "nat-manual-bottom", 4),
        ("automatic_object_settings", "host-unreconciled", None),
    ]

    fwd_view = nat_res.effective_views[1]
    assert fwd_view.reconciled_owner_uid == "host-web"
    assert fwd_view.auto_generated is True

    web_obj_view = next(
        v for v in nat_res.views if v.source_kind == "automatic_object_settings" and v.owner_uid == "host-web"
    )
    assert web_obj_view.reconciled_rule_uids == ("nat-auto-fwd",)

    orphan_view = nat_res.effective_views[-1]
    assert orphan_view.owner_uid == "host-unreconciled"
    assert any(issue.relationship_status == "unreconciled_auto_nat" for issue in orphan_view.issues)


def test_scoped_view_isolates_domains_resolves_install_on_and_checks_completeness():
    source = _bundle([
        {
            "command": "show-domains",
            "data": {
                "objects": [
                    {"uid": "dom-a", "name": "DomainA", "type": "domain"},
                    {"uid": "dom-b", "name": "DomainB", "type": "domain"},
                ]
            },
        },
        {
            "command": "show-simple-gateways",
            "domain": "DomainA",
            "domain_uid": "dom-a",
            "data": {
                "objects": [
                    {"uid": "gw-a1", "name": "GW-1", "type": "simple-gateway"},
                    {"uid": "gw-a2", "name": "GW-2", "type": "simple-gateway"},
                ]
            },
        },
        {
            "command": "show-simple-gateways",
            "domain": "DomainB",
            "domain_uid": "dom-b",
            "data": {
                "objects": [
                    {"uid": "gw-b1", "name": "GW-1", "type": "simple-gateway"},
                ]
            },
        },
        {
            "command": "show-packages",
            "domain": "DomainA",
            "domain_uid": "dom-a",
            "data": {
                "objects": [
                    {
                        "uid": "pkg-a",
                        "name": "Standard",
                        "type": "package",
                        "installation-targets": [{"uid": "gw-a1", "name": "GW-1"}],
                        "access-layers": [{"uid": "layer-a", "name": "Network"}],
                    }
                ]
            },
        },
        {
            "command": "show-packages",
            "domain": "DomainB",
            "domain_uid": "dom-b",
            "data": {
                "objects": [
                    {
                        "uid": "pkg-b",
                        "name": "Standard",
                        "type": "package",
                        "installation-targets": "all",
                        "access-layers": [{"uid": "layer-b", "name": "Network"}],
                    }
                ]
            },
        },
        {
            "command": "show-access-rulebase",
            "domain": "DomainA",
            "domain_uid": "dom-a",
            "package": "Standard",
            "package_uid": "pkg-a",
            "data": {
                "uid": "layer-a",
                "name": "Network",
                "implicit-cleanup-action": "drop",
                "rulebase": [
                    {
                        "uid": "r-policy-targets",
                        "name": "Rule-PT",
                        "type": "access-rule",
                        "install-on": [{"uid": "pt", "name": "Policy Targets"}],
                    },
                    {
                        "uid": "r-direct-gw1",
                        "name": "Rule-GW1",
                        "type": "access-rule",
                        "install-on": [{"uid": "gw-a1", "name": "GW-1"}],
                    },
                    {
                        "uid": "r-other-gw2",
                        "name": "Rule-GW2",
                        "type": "access-rule",
                        "install-on": [{"uid": "gw-a2", "name": "GW-2"}],
                    },
                    {
                        "uid": "r-unresolved",
                        "name": "Rule-Unknown",
                        "type": "access-rule",
                        "install-on": [{"uid": "gw-missing", "name": "Missing-GW"}],
                    },
                ],
            },
        },
        {
            "command": "show-access-rulebase",
            "domain": "DomainB",
            "domain_uid": "dom-b",
            "package": "Standard",
            "package_uid": "pkg-b",
            "data": {
                "uid": "layer-b",
                "name": "Network",
                # Intentionally omit implicit-cleanup-action to verify fail-closed detection
                "rulebase": [
                    {
                        "uid": "r-b-pt",
                        "name": "Rule-B-PT",
                        "type": "access-rule",
                        "install-on": [{"uid": "pt", "name": "Policy Targets"}],
                    }
                ],
            },
        },
        {
            "command": "gaia/show-configuration",
            "gateway": "GW-1",
            "domain": "DomainA",
            "domain_uid": "dom-a",
            "data": {
                "cli_text": (
                    "set interface eth0 ipv4-address 192.0.2.1 mask-length 24\n"
                    "set static-route default nexthop gateway address 192.0.2.254 on\n"
                )
            },
        },
    ])

    result = CheckPointSourceReporter().analyze_source(source)

    view_a = build_scoped_view(
        result.config,
        result.derived,
        domain="DomainA",
        package="Standard",
        gateway="GW-1",
    )
    assert view_a.scope.domain_uid == "dom-a"
    assert view_a.scope.package_uid == "pkg-a"
    assert view_a.scope.gateway_uid == "gw-a1"
    assert [e.rule_uid for e in view_a.applicable_traversal_entries] == ["r-policy-targets", "r-direct-gw1"]
    assert [e.rule_uid for e in view_a.excluded_traversal_entries] == ["r-other-gw2"]
    assert [e.rule_uid for e, _ in view_a.unresolved_install_on_entries] == ["r-unresolved"]
    assert len(view_a.gaia_interfaces) == 1
    assert len(view_a.gaia_static_routes) == 1
    assert view_a.layer_cleanups[0].action == "drop"
    assert view_a.completeness.complete is False
    assert "unresolved_install_on" in view_a.completeness.missing_evidence

    # DomainB has unknown implicit-cleanup-action and no Gaia data for DomainB's gateway if gated by completeness
    view_b = build_scoped_view(
        result.config,
        result.derived,
        domain="dom-b",
        package="Standard",
        gateway="GW-1",
        gaia_gateway="NONEXISTENT-GAIA",
        collection=(
            CheckPointCollectionDiagnostic(
                command="show-access-rulebase",
                source_plane="management",
                domain="DomainB",
                domain_uid="dom-b",
                package="Standard",
                package_uid="pkg-b",
                status=CollectionStatus.API_ERROR,
                complete=False,
                error="Timed out",
            ),
        ),
    )
    assert view_b.scope.domain_uid == "dom-b"
    assert view_b.scope.package_uid == "pkg-b"
    assert view_b.scope.gateway_uid == "gw-b1"
    assert [e.rule_uid for e in view_b.applicable_traversal_entries] == ["r-b-pt"]
    assert view_b.layer_cleanups[0].status == "unknown"
    assert view_b.completeness.complete is False
    assert "unknown_layer_cleanup:layer-b" in view_b.completeness.missing_evidence
    assert "missing_gaia_interfaces" in view_b.completeness.missing_evidence
    assert "missing_gaia_routes" in view_b.completeness.missing_evidence
    assert "show-access-rulebase" in view_b.completeness.incomplete_commands


def test_scoped_view_cluster_install_on_and_complete_evidence():
    source = _bundle(
        [
            {
                "command": "show-simple-gateways",
                "data": {
                    "objects": [
                        {"uid": "mem-1", "name": "FW-NODE1", "type": "simple-gateway"},
                        {"uid": "mem-2", "name": "FW-NODE2", "type": "simple-gateway"},
                    ]
                },
            },
            {
                "command": "show-simple-clusters",
                "data": {
                    "objects": [
                        {
                            "uid": "cl-1",
                            "name": "FW-CLUSTER",
                            "type": "simple-cluster",
                            "members": [{"uid": "mem-1"}, {"uid": "mem-2"}],
                        }
                    ]
                },
            },
            {
                "command": "show-packages",
                "data": {
                    "objects": [
                        {
                            "uid": "pkg-1",
                            "name": "Standard",
                            "type": "package",
                            "access-layers": [{"uid": "lay-1", "name": "Network"}],
                        }
                    ]
                },
            },
            {
                "command": "show-access-rulebase",
                "package": "Standard",
                "package_uid": "pkg-1",
                "data": {
                    "uid": "lay-1",
                    "name": "Network",
                    "implicit-cleanup-action": "accept",
                    "rulebase": [
                        {
                            "uid": "r-cl",
                            "name": "Allow-Cluster",
                            "type": "access-rule",
                            "install-on": [{"uid": "cl-1", "name": "FW-CLUSTER"}],
                        }
                    ],
                },
            },
            {
                "command": "gaia/show-configuration",
                "gateway": "FW-NODE1",
                "data": {
                    "cli_text": (
                        "set interface eth0 ipv4-address 192.0.2.2 mask-length 24\n"
                        "set static-route 10.0.0.0/8 nexthop gateway address 192.0.2.1 on\n"
                    )
                },
            },
        ],
        completeness={
            "show-packages": {"command": "show-packages", "status": "SUCCESS_WITH_DATA", "complete": True},
            "show-access-rulebase": {"command": "show-access-rulebase", "status": "SUCCESS_WITH_DATA", "complete": True},
        },
    )

    result = CheckPointSourceReporter().analyze_source(source)
    derived = build_checkpoint_derived_views(result.config, result.collection)
    view = build_scoped_view(
        result.config,
        derived,
        package="Standard",
        gateway="FW-CLUSTER",
        collection=result.collection,
    )
    assert view.scope.gateway_kind == "cluster"
    assert [e.rule_uid for e in view.applicable_traversal_entries] == ["r-cl"]
    assert view.layer_cleanups[0].action == "accept"
    assert view.completeness.complete is True
    assert any("ClusterXL" in issue for issue in view.issues)


def test_preview_exposes_policy_fields_and_absent_collection_is_unknown():
    from fwmigrate.vendors.checkpoint.derived import _derived_completeness
    from fwmigrate.vendors.checkpoint.web_report import build_checkpoint_preview

    source = _bundle([{
        "command": "show-access-rulebase",
        "data": {"uid": "layer-1", "name": "Network", "rulebase": [{
            "uid": "rule-1", "name": "Disabled rule", "type": "access-rule",
            "rule-number": 1, "enabled": False, "source-negate": True,
        }]},
    }])
    result = CheckPointSourceReporter().analyze_source(source)
    rows = build_checkpoint_preview(result, detail_section="policies")["rows"]
    assert len(rows) == 1
    assert rows[0]["enabled"] is False
    assert rows[0]["source_negate"] is True
    assert rows[0]["rule_uid"] == "rule-1"
    diagnostic = CheckPointCollectionDiagnostic(
        command="show-hosts", source_plane="management",
        status=CollectionStatus.SUCCESS_WITH_DATA, complete=True,
    )
    coverage = _derived_completeness((diagnostic,), {"show-nat-rulebase"})
    assert coverage.unknown is True
    assert coverage.complete is False


def test_indexed_reconciliation_preserves_order_and_conflicts():
    from fwmigrate.vendors.checkpoint.extraction.reconcile import reconcile_append
    from fwmigrate.vendors.checkpoint.model.address import CPHost

    items = [
        CPHost(uid="one", domain_uid="a", name="one", ipv4_address="192.0.2.1",
               explicit_fields=("name", "ipv4_address")),
        CPHost(uid="two", domain_uid="a", name="two", explicit_fields=("name",)),
        CPHost(uid="one", domain_uid="a", name="one", comments="description",
               explicit_fields=("name", "comments")),
        CPHost(uid="one", domain_uid="a", name="one", ipv4_address="192.0.2.2",
               explicit_fields=("name", "ipv4_address")),
        CPHost(uid="one", domain_uid="b", name="one", explicit_fields=("name",)),
    ]
    scan, indexed, positions = [], [], {}
    for item in items:
        reconcile_append(scan, item)
        reconcile_append(indexed, item, positions=positions)
    assert indexed == scan
    assert len(indexed) == 4
    assert indexed[0].comments == "description"


def test_checkpoint_deferred_sections_match_full_preview():
    from fwmigrate.vendors.checkpoint.web_report import build_checkpoint_preview

    source = _bundle([{
        "command": "show-hosts", "data": {"objects": [
            {"uid": "host-1", "name": "Host", "type": "host", "ipv4-address": "192.0.2.1"},
        ]},
    }])
    result = CheckPointSourceReporter().analyze_source(source)
    full = build_checkpoint_preview(result)
    initial = build_checkpoint_preview(result, defer_details=True)
    for key, count in initial["deferred_sections"].items():
        assert initial["sections"][key] == []
        assert count == len(full["sections"][key])
        assert build_checkpoint_preview(result, detail_section=key)["rows"] == full["sections"][key]
    assert initial["source"]["hosts"] == []
    assert full["sections"]["addresses"][0]["address_kind"] == "ip_host"


def test_checkpoint_direct_reference_preview_is_domain_scoped():
    from fwmigrate.vendors.checkpoint.web_report import build_checkpoint_preview

    source = _bundle([
        {"command": "show-hosts", "domain": domain, "domain_uid": uid,
         "data": {"objects": [{"uid": host, "name": "Shared Name", "type": "host",
                                "ipv4-address": "192.0.2.1"}]}}
        for domain, uid, host in (("A", "dom-a", "host-a"), ("B", "dom-b", "host-b"))
    ] + [{
        "command": "show-access-rulebase", "domain": "A", "domain_uid": "dom-a",
        "data": {"uid": "layer-a", "name": "Network", "rulebase": [{
            "uid": "rule-a", "name": "Only A", "type": "access-rule",
            "rule-number": 1, "source": [{"uid": "host-a", "name": "Shared Name"}],
        }]},
    }])
    result = CheckPointSourceReporter().analyze_source(source)
    rows = build_checkpoint_preview(result, detail_section="addresses")["rows"]
    by_uid = {row["uid"]: row for row in rows}
    assert by_uid["host-a"]["reference_count"] == 1
    assert by_uid["host-a"]["incoming_references"][0]["source_name"] == "Only A"
    assert by_uid["host-b"]["reference_count"] == 0


def test_builtin_targets_external_identities_and_gateway_endpoints_resolve_cleanly():
    source = _bundle([
        {
            "command": "show-simple-gateways",
            "domain": "SMC User",
            "domain_uid": "dom-user",
            "data": {"objects": [{"uid": "gw-1", "name": "GW-1", "type": "simple-gateway"}]},
        },
        {
            "command": "show-simple-clusters",
            "domain": "SMC User",
            "domain_uid": "dom-user",
            "data": {"objects": [{"uid": "cl-1", "name": "CL-1", "type": "simple-cluster"}]},
        },
        {
            "command": "show-service-groups",
            "domain": "IPS Data",
            "domain_uid": "a0bbbc99-adef-4ef8-bb6d-cebcebcebceb",
            "data": {"objects": [{"uid": "svc-ips", "name": "IPS_Group", "type": "service-group"}]},
        },
        {
            "command": "show-access-roles",
            "domain": "SMC User",
            "domain_uid": "dom-user",
            "data": {
                "objects": [
                    {
                        "uid": "role-1",
                        "name": "AD-Role",
                        "type": "access-role",
                        "users": [{"uid": "ad-u1", "name": "user1", "type": "ad-user"}],
                        "groups": [{"uid": "ad-g1", "name": "group1", "type": "ad-group"}],
                    }
                ]
            },
        },
        {
            "command": "show-access-rulebase",
            "domain": "SMC User",
            "domain_uid": "dom-user",
            "data": {
                "uid": "layer-1",
                "name": "Network",
                "rulebase": [
                    {
                        "uid": "rule-1",
                        "name": "BGP and targets",
                        "type": "access-rule",
                        "rule-number": 1,
                        "source": [{"uid": "cl-1", "name": "CL-1"}],
                        "destination": [{"uid": "gw-1", "name": "GW-1"}],
                        "service": [
                            {"uid": "svc-ips", "name": "IPS_Group"},
                            {"uid": "97aeb36a-9aea-11d5-bd16-0090272ccb30", "name": "Any"},
                        ],
                        "install-on": [
                            {"uid": "6c488338-8eec-4103-ad21-cd461ac2c476", "name": "Policy Targets"}
                        ],
                    }
                ],
            },
        },
        {
            "command": "show-https-rulebase",
            "domain": "SMC User",
            "domain_uid": "dom-user",
            "data": {
                "uid": "https-layer-1",
                "name": "Default Outbound Layer",
                "rulebase": [
                    {
                        "uid": "https-1",
                        "name": "HTTPS Rule",
                        "type": "https-rule",
                        "destination": [{"uid": "f99b1488-7510-11e2-8668-87656188709b", "name": "Internet"}],
                        "install-on": [{"uid": "213f0a22-49da-4719-94b3-f2d74623f3fb", "name": "Policy HTTPS Targets"}],
                    }
                ],
            },
        },
    ])
    result = CheckPointSourceReporter().analyze_source(source)
    assert result.derived.broken_references == ()


def test_show_objects_dispatches_verified_types_and_separates_inventory_telemetry():
    from fwmigrate.vendors.checkpoint.web_report import build_checkpoint_preview

    source = _bundle([
        {
            "command": "show-objects",
            "domain": "Check Point Data",
            "domain_uid": "a0bbbc99-adef-4ef8-bb6d-defdefdefdef",
            "data": {
                "objects": [
                    {"uid": "dyn-1", "name": "LocalMachine", "type": "dynamic-net-obj"},
                    {"uid": "sch-1", "name": "Midnight", "type": "scheduled-event"},
                    {"uid": "gtp-1", "name": "gtp_v2_default", "type": "gtp-v2"},
                    {"uid": "cit-1", "name": "Citrix_ICA_printing", "type": "tcp-citrix"},
                    {"uid": "sub-1", "name": "Pointcast", "type": "tcp-subservice"},
                    {"uid": "unk-1", "name": "predefined_interface_container", "type": "predefined-interface-container"},
                ]
            },
        },
        {
            "command": "backup/management-inventory",
            "data": {
                "objects": [
                    {"uid": "s1", "name": "auditlogschema", "type": "backup-cpm-skipped-schema"},
                    {"uid": "u1", "name": "rulebaseentitylocalinstance_data", "type": "backup-policy-unresolved-owner"},
                ]
            },
        },
    ])
    result = CheckPointSourceReporter().analyze_source(source)
    assert len(result.config.dynamic_addresses) == 1
    assert len(result.config.times) == 1
    assert len(result.config.services) == 3

    preview = build_checkpoint_preview(result)
    assert len(preview["source_inventory"]) == 3
    unsupported_types = {row["object_type"] for row in preview["unsupported"]["inventory"]}
    # Unresolved-owner records are retained diagnostic evidence, not unsupported objects.
    assert unsupported_types == {"predefined-interface-container"}
    assert {row["object_type"] for row in preview["source_inventory"]} == {
        "predefined-interface-container", "backup-cpm-skipped-schema", "backup-policy-unresolved-owner",
    }
