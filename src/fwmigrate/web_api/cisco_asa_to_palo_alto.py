"""Source-only HTTP transport for Cisco ASA to Palo Alto PAN-OS 11.1 offline exports."""

from fwmigrate.web_support.asa_migration import register_asa_routes


def register_cisco_asa_to_palo_alto_routes(app):
    register_asa_routes(app, "cisco_asa_to_palo_alto", "PAN-OS", "palo_alto_config.set")
