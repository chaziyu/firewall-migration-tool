"""Exact optional-kernel parity on synthetic Check Point evidence."""

import io
import random

import pytest

from fwmigrate.collection.checkpoint import backup_fwset, backup_native_evidence, backup_sql

pytestmark = [pytest.mark.native, pytest.mark.parity]


@pytest.fixture
def native():
    return pytest.importorskip("fwmigrate.collection.checkpoint._checkpoint_native")


def _outcome(call, *args, **kwargs):
    try:
        return ("ok", call(*args, **kwargs))
    except (ValueError, backup_sql.CollectionError) as exc:
        return ("error", type(exc))


def test_copy_kernel_parity(native, monkeypatch):
    rng = random.Random(42)
    fixtures = [
        b"", b"\\N", b"\\\\N", b"\\x", b"\\x4z", b"\\777", b"\\",
        b"\\303\\251", b"a\\nb\\tc", b"literal\x00", b"\\0",
    ]
    alphabet = b"abc012789ABCDEFx\\\xff \t"
    fixtures += [bytes(rng.choice(alphabet) for _ in range(rng.randrange(64))) for _ in range(500)]
    monkeypatch.setattr(backup_sql, "NATIVE", native)
    for raw in fixtures:
        assert _outcome(backup_sql._copy_text, raw) == _outcome(backup_sql._copy_text_python, raw)


@pytest.mark.parametrize("text", [
    "", " \r\n\t", ":flag :value (alpha:beta)", '(:name ("x y") :name (other))',
    ':password ("hidden") :private-key (hidden) :passwd (hidden)',
    ': (ReferenceObject :Uid ("{00000000-0000-0000-0000-000000000001}"))',
    r':quoted ("a\nb\tc\r\"\\")', ":nested ((one) (two))",
    ":bare :empty ()", ")", "(a", '("unterminated', '("escape\\',
    ":key (中文)", "(".join([""] * 80) + "x" + ")" * 79,
])
def test_fwset_kernel_parity(native, monkeypatch, text):
    monkeypatch.setattr(backup_fwset, "NATIVE", None)
    expected = _outcome(backup_fwset.parse_fwset, text)
    monkeypatch.setattr(backup_fwset, "NATIVE", native)
    assert _outcome(backup_fwset.parse_fwset, text) == expected


@pytest.mark.parametrize("uid_budget", [0, 1, 5])
@pytest.mark.parametrize("rule_budget", [None, 0, 5])
def test_native_field_and_order_parity(native, monkeypatch, uid_budget, rule_budget):
    uid = b"12345678-1234-1234-1234-123456789ABC"
    data = (b"(\n\t:network_objects (\n\t:services (\n\t:rule (\n"
            b"\t\t:admininfo (\n\t\t\t:chkpf_uid (" + uid + b")\n"
            b"\t\t)\n\t\t:source (\n\t\t\t:uid (\"{" + uid + b"}\")\r\n"
            b"\t\t)\n\t)\n\t:UID (" + uid.lower() + b")\n"
            b"\t:uid (12345678-1234-1234-1234-123456789abd)\n"
            b":uid (invalid)\n:uidx (" + uid + b")\n"
            b"\t:track (Log)\n" + b"x" * 70000 + b"\n:TYPE (host)\n)")
    monkeypatch.setattr(backup_native_evidence, "_CHUNK", 97)
    monkeypatch.setattr(backup_native_evidence, "NATIVE", None)
    expected = backup_native_evidence._read_evidence(io.BytesIO(data), len(data), uid_budget, rule_budget)
    monkeypatch.setattr(backup_native_evidence, "NATIVE", native)
    actual = backup_native_evidence._read_evidence(io.BytesIO(data), len(data), uid_budget, rule_budget)
    assert actual == expected
