"""Check domain imports and the desktop compilation manifest."""

import importlib.util
import inspect
import subprocess
import sys

from scripts.build.build_nuitka_modules import TARGET_MODULES
from fwmigrate.vendors.fortigate.extraction.registry import BINDINGS
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig


def test_compilation_targets_resolve():
    assert len(TARGET_MODULES) == len(set(TARGET_MODULES))
    assert all(importlib.util.find_spec(name) is not None for name in TARGET_MODULES)


def test_domain_modules_import_in_either_order():
    script = """\
import importlib, pkgutil, sys
import fwmigrate.vendors.fortigate.extraction as package
names = [item.name for item in pkgutil.walk_packages(package.__path__, package.__name__ + '.')]
for name in sorted(names, reverse=sys.argv[1] == 'reverse'):
    importlib.import_module(name)
"""
    for order in ("forward", "reverse"):
        subprocess.run([sys.executable, "-c", script, order], check=True, capture_output=True, text=True)


def test_registered_handlers_accept_their_owning_domain():
    for binding in BINDINGS:
        domain = binding.domain
        parameters = list(inspect.signature(binding.handler).parameters.values())
        assert [parameter.name for parameter in parameters[:2]] == ["index", "config"]
        assert parameters[0].annotation == "SectionIndex"
        assert parameters[1].annotation == FortiGateConfig.model_fields[domain].annotation.__name__
