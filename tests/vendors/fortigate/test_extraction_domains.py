"""Check domain imports and the desktop compilation manifest."""

import importlib.util
import inspect
import subprocess
import sys

from scripts.build.build_nuitka_modules import TARGET_MODULES
from fwmigrate.vendors.fortigate.extraction.selected_sections import registry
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
    for name, handler in vars(registry).items():
        if not name.startswith("extract_") or name == "extract_selected_sections":
            continue
        domain = handler.__module__.split(".extraction.", 1)[1].split(".", 1)[0]
        parameters = list(inspect.signature(handler).parameters.values())
        assert [parameter.name for parameter in parameters[:2]] == ["index", "config"]
        assert parameters[0].annotation == "SectionIndex"
        assert parameters[1].annotation == FortiGateConfig.model_fields[domain].annotation.__name__
