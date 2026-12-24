from __future__ import annotations

import re

import pytest

from fwmigrate.collection.cisco_asa import CiscoASACollector
from fwmigrate.vendors.cisco_asa.collection_source import CiscoASACollectedSourceSanitizer
from fwmigrate.vendors.cisco_asa.sanitizer import sanitize_cisco_asa_source
from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot


SINGLE_CONFIG = """ASA Version 9.18
hostname asa
interface GigabitEthernet0/0
 nameif outside
 ip address 192.0.2.1 255.255.255.0
"""
SYSTEM_CONFIG = """ASA Version 9.18
mode multiple
admin-context admin
context blue
  allocate-interface GigabitEthernet0/1
  config-url disk0:/blue.cfg
context admin
  allocate-interface GigabitEthernet0/0
  config-url disk0:/admin.cfg
"""


class FakeSSH:
    def __init__(self, *, mode="single", inventory=None, configs=None, denied=(), metadata_outputs=None, timeouts=None):
        self.mode = mode
        self.inventory = inventory or ['Context "admin", has been created', 'Context "blue", has been created']
        self.configs = configs or {"single": SINGLE_CONFIG, "system": SYSTEM_CONFIG,
                                   "admin": "hostname asa-admin\ninterface GigabitEthernet0/0\n nameif admin\n",
                                   "blue": "hostname asa-blue\ninterface GigabitEthernet0/1\n nameif inside\n"}
        self.denied = set(denied)
        self.metadata_outputs = metadata_outputs or {}
        self.timeouts = dict(timeouts or {})
        self.command_counts = {}
        self.context = "single"
        self.commands = []
        self.disconnected = False
        self.strict = None

    def send_command(self, command, read_timeout):
        self.commands.append(command)
        self.command_counts[command] = self.command_counts.get(command, 0) + 1
        if self.command_counts[command] <= self.timeouts.get(command, 0):
            raise ReadTimeout("synthetic timeout")
        if command in self.denied:
            return "% Authorization failed"
        if command == "show mode":
            return f"Security context mode: {self.mode}"
        if command == "changeto system":
            self.context = "system"
            return ""
        match = re.fullmatch(r"changeto context ([\w.-]+)", command)
        if match:
            self.context = match.group(1)
            return ""
        if command == "show context":
            return "\n".join(self.inventory)
        if command == "show running-config":
            return self.configs.get(self.context, "")
        if command in {"show firewall", "show version", "show failover"}:
            return self.metadata_outputs[command]
        raise AssertionError(command)

    def set_base_prompt(self):
        return "asa#" if self.context == "single" else f"asa/{self.context}#"

    def find_prompt(self):
        return self.set_base_prompt()

    def clear_buffer(self):
        pass

    def disconnect(self):
        self.disconnected = True


def options():
    return {"host": "192.0.2.1", "port": 22, "username": "admin", "password": "test"}


class ReadTimeout(Exception):
    pass


def test_single_mode_tests_actual_read_authority_and_collects_read_only():
    sessions = []

    def factory(**kwargs):
        sessions.append(FakeSSH())
        assert kwargs["ssh_strict"] is True and kwargs["system_host_keys"] is True
        return sessions[-1]

    collector = CiscoASACollector(factory)
    collector.test_connection(options())
    source = collector.collect(options())
    assert sessions[0].commands == ["show mode", "show running-config"]
    assert source.status.value == "SUCCESS"
    assert source.parts[0].name == "running-config"
    assert "configure" not in " ".join(sessions[1].commands).lower()
    assert all(session.disconnected for session in sessions)


def test_multiple_mode_reconciles_inventory_and_verifies_each_context_switch():
    session = FakeSSH(mode="multiple")
    source = CiscoASACollector(lambda **_: session).collect(options())
    assert source.status.value == "SUCCESS"
    assert {part.name for part in source.parts if part.complete} == {
        "contexts", "system/running-config", "context/admin/running-config", "context/blue/running-config"
    }
    assert source.source_text.count("changeto context ") == 2
    assert source.source_text.index("changeto context blue") < source.source_text.index("changeto context admin")
    assert "fwmigrate-context-inventory: admin" in source.source_text
    assert session.context == "system"


def test_table_inventory_accepts_wrapped_admin_context_row_and_rejects_duplicates():
    session = FakeSSH(mode="multiple", inventory=[
        "Context Name Class Interfaces",
        "blue default GigabitEthernet0/1",
        "admin* default",
        "  GigabitEthernet0/0",
    ])
    source = CiscoASACollector(lambda **_: session).collect(options())
    assert source.status.value == "SUCCESS"
    duplicate_session = FakeSSH(mode="multiple", inventory=[
        "blue default GigabitEthernet0/1", "blue default GigabitEthernet0/2", "admin* default",
    ])
    duplicate = CiscoASACollector(lambda **_: duplicate_session).collect(options())
    assert duplicate.status.value == "PARTIAL"
    assert any(part.failure_reason == "CONTEXT_INVENTORY_MISMATCH" for part in duplicate.parts)


def test_inventory_mismatch_is_partial_and_context_is_recovered():
    session = FakeSSH(mode="multiple", inventory=['Context "admin", has been created'])
    source = CiscoASACollector(lambda **_: session).collect(options())
    assert source.status.value == "PARTIAL"
    assert any(part.failure_reason == "CONTEXT_INVENTORY_MISMATCH" for part in source.parts)
    assert session.context == "system"


def test_read_timeout_retries_once_only_after_prompt_recovery():
    session = FakeSSH(timeouts={"show running-config": 1})
    source = CiscoASACollector(lambda **_: session).collect(options())
    assert source.status.value == "SUCCESS"
    assert session.command_counts["show running-config"] == 2

    session = FakeSSH(timeouts={"show running-config": 2})
    with pytest.raises(Exception, match="timed out"):
        CiscoASACollector(lambda **_: session).collect(options())
    assert session.command_counts["show running-config"] == 2


def test_failed_context_read_recovers_to_system_before_next_context():
    configs = dict(FakeSSH(mode="multiple").configs)
    configs["blue"] = ""
    session = FakeSSH(mode="multiple", configs=configs)
    source = CiscoASACollector(lambda **_: session).collect(options())
    assert source.status.value == "PARTIAL"
    assert session.commands.index("changeto system", 1) < session.commands.index("changeto context admin")


def test_unauthorized_actual_configuration_read_fails_without_returning_device_text():
    session = FakeSSH(denied={"show running-config"})
    with pytest.raises(Exception, match="rejected"):
        CiscoASACollector(lambda **_: session).test_connection(options())
    assert session.disconnected


def test_unknown_show_mode_reply_is_rejected():
    session = FakeSSH()
    session.send_command = lambda *_args, **_kwargs: "security mode unclear"
    with pytest.raises(Exception, match="clear ASA context mode"):
        CiscoASACollector(lambda **_: session).collect(options())


def test_optional_metadata_is_typed_and_round_trips_without_changing_native_text():
    outputs = {
        "show firewall": "Firewall mode: Routed\n",
        "show version": "Cisco Adaptive Security Appliance Software Version 9.18(4)\nHardware: ASA5516, 8192 MB RAM\n",
        "show failover": "This host: Primary - Active\nOther host: Secondary - Standby\n",
    }
    session = FakeSSH(metadata_outputs=outputs)
    source = CiscoASACollector(lambda **_: session).collect(options())
    assert source.metadata == {"multi_context": False, "firewall_mode": "Routed", "software_version": "9.18(4)",
                               "platform": "ASA5516", "failover_state": "Primary: Active; Secondary: Standby"}
    assert "show version" not in source.source_text
    restored = parse_snapshot(__import__("json").dumps(make_snapshot(source)).encode())
    assert restored.metadata == source.metadata


def test_optional_metadata_command_failures_only_add_warnings():
    source = CiscoASACollector(lambda **_: FakeSSH()).collect(options())
    assert source.status.value == "SUCCESS"
    assert len(source.parts) == 1 and source.parts[0].complete
    assert len(source.warnings) == 3


def test_active_active_failover_state_keeps_local_group_states():
    from fwmigrate.collection.cisco_asa import _metadata_from_failover

    assert _metadata_from_failover("Group 1 State: Active\nGroup 2 State: Standby\n") == (
        "Group 1: Active; Group 2: Standby"
    )


def test_asa_redaction_is_idempotent_and_preserves_command_structure():
    source = """username admin password 0 fake-local
enable secret 5 fake-enable
aaa-server radius protocol radius
 key fake-aaa
tunnel-group vpn general-attributes
 password "fake vpn secret"
 crypto ikev1 pre-shared-key fake-vpn-psk
 ldap-login-password fake-ldap-password
failover key fake-failover
snmp-server community fake-community
snmp-server user monitor group v3 auth sha fake-auth priv aes 128 fake-priv
ntp authentication-key 3 md5 fake-ntp
context blue
 config-url https://user:fake-url-secret@example.test/blue.cfg
access-list EDGE line 10 extended permit ip any any
access-list EDGE line 20 extended deny ip any any
access-list OBJECTS extended permit ip object password object key
nat (inside,outside) source static A A
nat (inside,outside) source dynamic B interface
interface GigabitEthernet0/1
 nameif password
snmp-server host inside 192.0.2.5 key
username password-date password 0 fake-date
"""
    expected = sanitize_cisco_asa_source(source)
    assert sanitize_cisco_asa_source(expected) == expected
    assert CiscoASACollectedSourceSanitizer().sanitize(source) == expected
    for secret in ("fake-local", "fake-enable", "fake-aaa", "fake vpn secret", "fake-vpn-psk",
                   "fake-ldap-password", "fake-failover", "fake-community", "fake-auth", "fake-priv",
                   "fake-ntp", "fake-url-secret", "fake-date"):
        assert secret not in expected
    assert "nameif password" in expected
    assert "snmp-server host inside 192.0.2.5 key" in expected
    assert "username password-date" in expected
    assert "object password object key" in expected
    assert expected.index("line 10") < expected.index("line 20")
    assert expected.index("source static") < expected.index("source dynamic")
