from fwmigrate.collection.cisco_ftd.fmc.backup_sensor import parse_sensor_dump
import pytest


def test_sensor_identity_uses_explicit_uuid_and_allowlisted_fields():
    uid = "11111111-1111-4111-8111-111111111111"
    dump = ("CREATE TABLE sensor (\n"
            "  \x60uid\x60 varchar(36),\n"
            "  \x60name\x60 varchar(64),\n"
            "  \x60ip\x60 varchar(255),\n"
            "  \x60model\x60 varchar(255),\n"
            "  \x60password\x60 varchar(255)\n"
            ");\n"
            f"INSERT INTO sensor VALUES ('{uid}','Test-FTD','192.0.2.1','FTD 2130','secret');\n")
    result = parse_sensor_dump(dump.encode())
    assert result == {uid: {"name": "Test-FTD", "management_ip": "192.0.2.1", "model": "FTD 2130"}}
    conflict = dump + f"INSERT INTO sensor VALUES ('{uid}','Other','192.0.2.1','FTD 2130','secret');\n"
    assert parse_sensor_dump(conflict.encode()) == {}


@pytest.mark.parametrize(("value", "expected"), [
    ("192.0.2.1,", "192.0.2.1"),
    (" 192.0.2.1, ", "192.0.2.1"),
    ("2001:db8::1,", "2001:db8::1"),
    ("192.0.2.1,192.0.2.2", None),
    ("192.0.2.1,,", None),
    ("not-an-address,", None),
])
def test_sensor_ip_accepts_only_one_address(value, expected):
    uid = "11111111-1111-4111-8111-111111111111"
    dump = ("CREATE TABLE sensor (\n  `uid` varchar(36),\n  `name` varchar(64),\n"
            "  `ip` varchar(255)\n);\n"
            f"INSERT INTO sensor VALUES ('{uid}','Test-FTD','{value}');\n")
    assert parse_sensor_dump(dump.encode())[uid].get("management_ip") == expected
