"""Guard the FortiGate source model's canonical layout and contracts."""

from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.util
import inspect
import json
import pkgutil
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from pydantic import BaseModel

import fwmigrate.vendors.fortigate.model as model_package
from fwmigrate.vendors.fortigate.model.common.scope import source_scope
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig

MODEL_NAME = model_package.__name__
MODEL_ROOT = Path(model_package.__file__).parent
# Phase 7 removes only the root's temporary base and input validator.
PHASE_7_CONTRACT = "744fc29dfe6851e8db447e662092ef6f1ee84d9e2be37cf8c454f11984d46adc"


def _modules() -> list[str]:
    return [item.name for item in pkgutil.walk_packages(model_package.__path__, MODEL_NAME + ".")]


def test_canonical_modules_import_independently():
    def check_import(name: str) -> None:
        result = subprocess.run(
            [sys.executable, "-c", f"import importlib; importlib.import_module({name!r})"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, f"{name}: {result.stderr}"

    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(check_import, _modules()))


def test_source_model_contract_matches_baseline():
    inventory = {}
    for name in _modules():
        module = importlib.import_module(name)
        for class_name, cls in inspect.getmembers(module, inspect.isclass):
            if not issubclass(cls, BaseModel) or cls.__module__ != name:
                continue
            assert class_name not in inventory, class_name
            inventory[class_name] = {
                "bases": [base.__name__ for base in cls.__bases__],
                "fields": list(cls.model_fields),
                "schema": cls.model_json_schema(),
                "validators": sorted(cls.__pydantic_decorators__.field_validators),
                "serializers": sorted(cls.__pydantic_decorators__.field_serializers),
            }
    digest = hashlib.sha256(json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert digest == PHASE_7_CONTRACT
    assert len(inventory) == 268


def test_model_definitions_and_dependency_direction():
    definitions: Counter[str] = Counter()
    forbidden = {"extraction", "relationships", "transform", "derived", "validation", "export", "web_report"}
    for path in MODEL_ROOT.rglob("*.py"):
        parts = path.relative_to(MODEL_ROOT).with_suffix("").parts
        module = ".".join((MODEL_NAME, *parts))
        package = module if path.name == "__init__.py" else module.rpartition(".")[0]
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                definitions[node.name] += 1
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if isinstance(node, ast.Import):
                    imports = [alias.name for alias in node.names]
                else:
                    target = "." * node.level + (node.module or "")
                    imports = [importlib.util.resolve_name(target, package) if node.level else target]
                for target in imports:
                    if target.startswith("fwmigrate."):
                        assert target == MODEL_NAME or target.startswith(MODEL_NAME + "."), (path, target)
                    if "common" in parts:
                        assert not target.startswith(MODEL_NAME + ".") or target.startswith(
                            MODEL_NAME + ".common"
                        ), (path, target)
                    assert not forbidden.intersection(target.split(".")), (path, target)
    assert not {name: count for name, count in definitions.items() if count != 1}


def test_root_round_trip_preserves_nested_source_evidence():
    address = FGAddress(
        name="example",
        source_scope=source_scope("vdom", "tenant"),
        source_key="example",
        explicit_fields={"subnet"},
        subnet="192.0.2.1 255.255.255.255",
    )
    config = FortiGateConfig(objects={"addresses": [address]})
    restored = FortiGateConfig.model_validate(config.model_dump())
    assert type(restored.objects.addresses[0]) is FGAddress
    assert restored.model_dump() == config.model_dump()
    assert config.objects.addresses[0].source_scope == source_scope("vdom", "tenant")
