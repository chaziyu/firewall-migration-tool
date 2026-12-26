"""Source-only HTTP transport for Cisco ASA to FortiGate (7.4.6) offline exports."""

from fwmigrate.web_support.asa_migration import register_asa_routes


def register_cisco_asa_to_fortigate_routes(app):
    register_asa_routes(app, "cisco_asa_to_fortigate", "FortiGate", "fortigate_config.conf")
