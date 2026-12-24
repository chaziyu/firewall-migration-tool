import json

from fwmigrate.vendors.cisco_ftd.source_analysis import extract_cisco_ftd_source


def test_multilevel_acp_inheritance_order_actions_and_default_action():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "access_policies": [
            {
                "id": "acp-root",
                "name": "Root-ACP",
                "defaultAction": {"action": "BLOCK_ALL"},
                "rules": [
                    {
                        "id": "r-root-m",
                        "name": "Root-Mand",
                        "action": "BLOCK_RESET",
                        "enabled": True,
                        "metadata": {"section": "mandatory", "ruleIndex": 1},
                    },
                    {
                        "id": "r-root-d",
                        "name": "Root-Def",
                        "action": "MONITOR",
                        "enabled": True,
                        "metadata": {"section": "default", "ruleIndex": 2},
                    },
                ],
            },
            {
                "id": "acp-parent",
                "name": "Parent-ACP",
                "basePolicy": {"id": "acp-root", "name": "Root-ACP"},
                "rules": [
                    {
                        "id": "r-parent-m",
                        "name": "Parent-Mand",
                        "action": "TRUST",
                        "enabled": True,
                        "metadata": {"section": "mandatory", "ruleIndex": 1},
                    },
                    {
                        "id": "r-parent-d",
                        "name": "Parent-Def",
                        "action": "ALLOW",
                        "enabled": False,
                        "metadata": {"section": "default", "ruleIndex": 2},
                    },
                ],
            },
            {
                "id": "acp-child",
                "name": "Child-ACP",
                "inheritance_settings": [{"id": "inh-1", "basePolicy": {"id": "acp-parent", "name": "Parent-ACP"}}],
                "rules": [
                    {
                        "id": "r-child-m",
                        "name": "Child-Mand",
                        "action": "ALLOW",
                        "enabled": True,
                        "metadata": {"section": "mandatory", "ruleIndex": 1},
                    },
                    {
                        "id": "r-child-d",
                        "name": "Child-Def",
                        "action": "BLOCK_RESET",
                        "enabled": True,
                        "metadata": {"section": "default", "ruleIndex": 2},
                    },
                ],
            },
        ],
        "collection": {"status": "SUCCESS", "parts": []},
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    inh = result.derived.acp_inheritance
    assert inh is not None

    child = inh.policies["acp-child"]
    assert child.effective_order_status == "resolved"
    assert child.parent_chain == ("acp-parent", "acp-root")
    assert child.effective_default_action == "BLOCK_ALL"
    assert child.default_action_source_policy_id == "acp-root"

    assert [r.rule_id for r in child.effective_rules] == [
        "r-root-m",
        "r-parent-m",
        "r-child-m",
        "r-child-d",
        "r-parent-d",
        "r-root-d",
    ]
    assert [r.action for r in child.effective_rules] == [
        "BLOCK_RESET",
        "TRUST",
        "ALLOW",
        "BLOCK_RESET",
        "ALLOW",
        "MONITOR",
    ]
    assert child.effective_rules[4].enabled is False


def test_acp_inheritance_marks_unknown_on_cycle_or_missing_parent():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "access_policies": [
            {"id": "acp-a", "name": "A", "basePolicy": {"id": "acp-b"}, "rules": []},
            {"id": "acp-b", "name": "B", "basePolicy": {"id": "acp-a"}, "rules": []},
            {"id": "acp-orphan", "name": "Orphan", "basePolicy": {"id": "missing-parent"}, "rules": []},
        ],
        "collection": {"status": "SUCCESS", "parts": []},
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    inh = result.derived.acp_inheritance
    assert inh is not None
    assert inh.policies["acp-a"].effective_order_status == "unknown"
    assert "inheritance_cycle" in inh.policies["acp-a"].unknown_reasons
    assert inh.policies["acp-orphan"].effective_order_status == "unknown"
    assert "missing_parent_policy:missing-parent" in inh.policies["acp-orphan"].unknown_reasons




def test_nat_three_sections_auto_nat_sorting_identity_and_pat():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "objects": {
            "networkaddresses": [
                {"id": "net-16", "name": "Net-16", "type": "Network", "value": "10.0.0.0/16"},
                {"id": "net-24", "name": "Net-24", "type": "Network", "value": "10.1.0.0/24"},
                {"id": "host-1", "name": "Host-1", "type": "Host", "value": "10.2.0.5"},
            ]
        },
        "nat_policies": [
            {
                "id": "nat-1",
                "name": "Main-NAT",
                "manual_rules_before_auto": [
                    {
                        "id": "m-before",
                        "name": "Identity-Bypass",
                        "natType": "STATIC",
                        "identityNat": True,
                        "routeLookup": True,
                        "noProxyArp": True,
                        "dns": False,
                        "section": "BEFORE_AUTO",
                    }
                ],
                "auto_rules": [
                    # Intentionally in reverse evaluation order in collection:
                    {"id": "a-dyn-16", "name": "Dyn-16", "natType": "DYNAMIC", "originalNetwork": {"id": "net-16"}},
                    {"id": "a-stat-24", "name": "Stat-24", "natType": "STATIC", "originalNetwork": {"id": "net-24"}},
                    {
                        "id": "a-stat-host",
                        "name": "Stat-Host",
                        "natType": "STATIC",
                        "originalNetwork": {"id": "host-1"},
                        "interfaceInTranslatedNetwork": True,
                    },
                ],
                "manual_rules_after_auto": [
                    {"id": "m-after", "name": "Catchall-PAT", "natType": "DYNAMIC", "interfacePat": True}
                ],
                "manual_rules": [{"id": "m-unclass", "name": "Unclassified-Manual", "natType": "STATIC"}],
            }
        ],
        "collection": {"status": "SUCCESS", "parts": []},
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    nat_order = result.derived.nat_ordering
    assert nat_order is not None
    pol = nat_order.policies["nat-1"]
    assert pol.auto_order_status == "resolved"

    assert [r.rule_id for r in pol.section_1_before_auto] == ["m-before"]
    # Auto NAT sorted: Static /32 host -> Static /24 -> Dynamic /16
    assert [r.rule_id for r in pol.section_2_auto] == ["a-stat-host", "a-stat-24", "a-dyn-16"]
    assert [r.evaluation_order for r in pol.section_2_auto] == [2, 3, 4]
    assert [r.rule_id for r in pol.section_3_after_auto] == ["m-after"]
    assert [r.rule_id for r in pol.unclassified_manual_rules] == ["m-unclass"]


def test_auto_nat_marks_unknown_when_network_evidence_is_missing():
    bundle = {
        "format": "cisco-fmc-rest-export-v1",
        "source": "fmc-rest-api",
        "domain": {"id": "dom-1", "name": "Global"},
        "nat_policies": [
            {
                "id": "nat-1",
                "name": "Incomplete-NAT",
                "auto_rules": [{"id": "a-1", "name": "Missing-Net", "natType": "STATIC"}],
            }
        ],
        "collection": {"status": "SUCCESS", "parts": []},
    }

    result = extract_cisco_ftd_source(json.dumps(bundle))
    pol = result.derived.nat_ordering.policies["nat-1"]
    assert pol.auto_order_status == "unknown"
    assert pol.section_2_auto[0].evaluation_order is None
