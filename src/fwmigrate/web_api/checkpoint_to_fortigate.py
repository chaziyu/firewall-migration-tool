"""Check Point to fortigate source-only offline routes."""
from fwmigrate.web_support.checkpoint_migration import register_checkpoint_routes


def register_checkpoint_to_fortigate_routes(app):
    register_checkpoint_routes(app, "checkpoint_to_fortigate", "fortigate", "fortigate_config.conf")
