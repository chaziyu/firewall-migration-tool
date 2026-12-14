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
