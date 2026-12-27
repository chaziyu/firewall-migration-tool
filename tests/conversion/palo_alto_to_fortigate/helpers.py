"""Test helpers for inspecting the prepared plan and its rendered commands."""
from fwmigrate.conversion.palo_alto_to_fortigate.application import prepare_design
from fwmigrate.conversion.palo_alto_to_fortigate.rendering.renderer import FGCLIRenderer


def render_plan(analysis, options):
    prepared = prepare_design(analysis, options, "test-source")
    plan, parsed = prepared["_plan"], prepared["_options"]
    return plan, FGCLIRenderer().render(plan, parsed), parsed
