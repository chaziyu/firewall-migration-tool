"""Check Point to palo_alto source-only offline routes."""
from fwmigrate.web_support.checkpoint_migration import register_checkpoint_routes


def register_checkpoint_to_palo_alto_routes(app):
    register_checkpoint_routes(app, "checkpoint_to_palo_alto", "palo_alto", "palo_alto_config.set")
