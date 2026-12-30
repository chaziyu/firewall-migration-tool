"""Architecture boundary tests for directional conversion packages."""

from __future__ import annotations

import ast

from fwmigrate.conversion import ConversionPairRegistry
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.fortigate_to_palo_alto import (
    FortiGateToPaloAltoPlanner,
    PANMigrationPlan,
)
from tests.support.architecture import SRC_ROOT, parse_python_ast


def test_conversion_registry_is_directional_and_empty_by_default():
    registry = ConversionPairRegistry()
    assert registry.list() == ()


def test_builtin_conversion_registry_exposes_all_six_pairs():
    from fwmigrate.conversion.registry import conversion_pairs
    register_builtin_conversion_pairs()
    assert len(conversion_pairs.list()) == 6


def test_unimplemented_migration_pair_fails_closed():
    try:
        ConversionPairRegistry().get_pair("cisco_asa_to_fortigate")
    except KeyError as exc:
        assert "cisco_asa_to_fortigate" in str(exc)
    else:
        raise AssertionError("unimplemented migration pair must not be available")


def test_fortigate_to_palo_alto_planner_returns_a_plan():
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig

    plan = FortiGateToPaloAltoPlanner().plan(FortiGateConfig(), object())

    assert isinstance(plan, PANMigrationPlan)
    assert not hasattr(plan, "config")


def test_planning_boundary_does_not_depend_on_target_config_or_shared_ir():
    root = SRC_ROOT / "conversion"
    forbidden = {"PANOSConfig", "IRConfig", "TargetVendorConfig", "FGConfig", "FortiGateConfig"}

    for path in root.rglob("*.py"):
        tree = parse_python_ast(path)
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        assert not forbidden & (names | attributes), path


def test_pair_package_uses_grouped_modules_without_top_level_compatibility_shims():
    conversion_root = SRC_ROOT / "conversion"
    pair_roots = tuple(conversion_root / name for name in (
        "checkpoint_to_fortigate", "checkpoint_to_palo_alto",
        "cisco_asa_to_fortigate", "cisco_asa_to_palo_alto",
        "fortigate_to_palo_alto", "palo_alto_to_fortigate",
    ))
    retired_shims = {
        "addresses.py", "admin_suggestions.py", "cli_paths.py", "dhcp.py",
        "external_resource_suggestions.py", "identity_suggestions.py", "interfaces.py",
        "nat.py", "policies.py", "recommendation_engine.py", "renderer.py",
        "review_context.py", "review_evidence.py", "review_workflow.py", "routing.py",
        "schedules.py", "sdwan_suggestions.py", "security_suggestions.py", "services.py",
        "ssl_vpn_suggestions.py", "support_guidance.py", "target_candidates.py",
        "target_evidence.py", "target_intent.py", "target_object_reuse.py",
        "target_plan_validation.py", "target_suggestions.py", "target_validation.py",
        "topology.py", "vpn_suggestions.py",
    }

    for package in pair_roots:
        assert not {path.name for path in package.iterdir() if path.is_file()} & retired_shims
