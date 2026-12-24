"""Exact optional-kernel parity on synthetic Check Point evidence."""

import io
import random

import pytest

from fwmigrate.collection.checkpoint import backup_fwset, backup_native_evidence, backup_native_interfaces, backup_sql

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


@pytest.mark.parametrize("fwset_meta", [None, (0, 1, 2)])
def test_copy_batch_preserves_compaction_and_retention(native, monkeypatch, fwset_meta):
    monkeypatch.setattr(backup_sql, "NATIVE", None)
    fields = ["deleted", "dlesession", "cpmitable", "name", "objid",
              "type", "comments", "srcs", "fwset"]
    kinds = [0, 0, 0, 0, 0, 3, 4, 1, 2]
    plan = [(i, field, kind) for i, (field, kind) in enumerate(zip(fields, kinds))]
    uid = b"12345678-1234-1234-1234-123456789ABC"
    rows = [
        [b"f", b"0", b"network_objects", b"\\N", uid, b"valid_enum",
         b"some\\tcomment", b'["' + uid + b'"]', b":name (abc)"],
        [b"t", b"0", b"services", b"", uid, b"invalid enum",
         b"ordinary", b"[]", b"ignored"],
        [b"f", b"-1", b"services", "Unicode \u00e9".encode(), uid.lower(), b"\\N",
         b"\\N", b"not-json", b":port (443)"],
        [b"f", b"1", b"network_objects", b"\\x00", b"\\N", b"A" * 81,
         b"A" * 4097, b"\\N", b"ignored"],
    ]
    expected = []
    charge = 0
    for cells in rows:
        keep = fwset_meta is not None and cells[0] == b"f" and cells[1] in (b"0", b"-1")
        charge += sum(len(raw) if kind == 1 or (kind == 2 and keep)
                      else 0 if kind == 2 else min(len(raw), 4096)
                      for raw, kind in zip(cells, kinds))
        expected.append({field: backup_sql._compact(field, raw, retain_fwset=keep)
                         for field, raw in zip(fields, cells)})
    lines = [b"\t".join(cells) for cells in rows]
    assert native.compact_copy_rows(lines, plan, len(fields), fwset_meta, charge,
                                    backup_sql._compact_delegated) == (expected, charge)
    with pytest.raises(ValueError, match="memory limits"):
        native.compact_copy_rows(lines, plan, len(fields), fwset_meta, charge - 1,
                                 backup_sql._compact_delegated)
    with pytest.raises(ValueError, match="Malformed"):
        native.compact_copy_rows([b"too-few-cells"], plan, len(fields), fwset_meta,
                                 charge, backup_sql._compact_delegated)
    with pytest.raises(UnicodeDecodeError):
        native.compact_copy_rows([b"\xff"], [(0, "name", 0)], 1, None, 10,
                                 backup_sql._compact_delegated)


@pytest.mark.parametrize("budget", [0, 1, 2, 20])
@pytest.mark.parametrize("batch_size", [1, 4, 100])
def test_rule_order_state_preserves_ambiguity_and_indentation(native, monkeypatch, budget, batch_size):
    uid = b"12345678-1234-1234-1234-123456789ABC"
    lines = [
        b"\t:RuLe (", b"\t\t:ADMININFO (", b"\t\t\t:chkpf_uid ({" + uid + b"})",
        b"\t\t)", b"\t\t:source (", b"\t\t\t:chkpf_uid (" + uid + b")", b"\t\t)",
        b"\t:rule_adtr (", b"                :admininfo (",
        b"                        :chkpf_uid (\"" + uid + b"\")",
        b"\t\t:admininfo (", b"\t\t\t:chkpf_uid (" + uid + b")",
        b"\t:rule (", b"\t\t:admininfo (", b"\t\t\t:chkpf_uid (" + uid + b")",
        b"\t\t\t:chkpf_uid (" + uid + b")",
        b"\t:rule (", b"\t\t:admininfo (", b"\t\t\t:chkpf_uid (" + uid + b")",
        b"# comment", b" \t", b"\t\t)", b"\t)", b")",
    ]
    python = backup_native_evidence._RuleUIDScanner(budget)
    for line in lines:
        python.consume(line)
    python.finish()
    monkeypatch.setattr(backup_native_evidence, "NATIVE", native)
    accelerated = backup_native_evidence._RuleUIDScanner(budget)
    for i in range(0, len(lines), batch_size):
        accelerated.consume_batch(lines[i:i + batch_size])
    accelerated.finish()
    assert accelerated.uids == python.uids



@pytest.mark.parametrize("chunk_size", [1, 2, 15, 64, 4096, 65536])
@pytest.mark.parametrize("budget", [0, 100])
def test_interface_structural_kernel_parity(native, monkeypatch, chunk_size, budget):
    uid = "12345678-1234-1234-1234-123456789abc"
    domain = "12345678-1234-1234-1234-123456789abd"
    valid = (
        f'(:type (gateway) :admininfo (:chkpf_uid ("{{{uid}}}") :ngmdomain ("{{{domain}}}")) '
        ':interfaces (: (:officialname (eth0.10) :mtu (1500) :vlan_id (10) '
        ':vpn_trusted (false) :comments ("escaped \\" quote and ) ( :network_objects ("))))'
    ).encode()
    oversized = b'(:comments ("' + b"x" * (270 * 1024) + b'"))'
    fixtures = [
        b"(\n:NeTwOrK_ObJeCtS\n(\n: " + valid + b"\n: " + valid + b"\n))",
        b"(:network_objects (: " + valid + b"))",
        b"(:network_objects (: " + valid + b")",
        b"(:network_objects (: " + valid + b")) )",
        b"(:other (:network_objects (: " + valid + b")))",
        b"(:network_objects (: " + valid + b" : " + oversized + b"))",
        b"(:network_objects :not_a_section (: " + valid + b"))",
        b"(:description (\":network_objects (\") :network_objects (: " + valid + b"))",
        b"(:prefix_network_objects (: " + valid + b"))",
        b"(:network_objects (: " + valid + b" : (unterminated \")))",
        b"(" * 4097,
        b"(:network_objects (: (:interfaces ()) : (:interfaces ( \n\t )) "
        b": (:interfacesX (abc)) : (:prefix:interfaces (abc)) "
        b': (:comments (" :InTeRfAcEs (not-empty)")) : ' + valid + b"))",
        b"(:network_objects (: (:interfaces ( \v\f abc)) : (:interfaces \n( ))) )",
    ]
    # Large malformed fixtures need not run byte by byte; the smaller
    # fixtures above already exercise split markers and escapes.
    if chunk_size < 64:
        fixtures = [data for data in fixtures if len(data) < 4097]
    for data in fixtures:
        outputs = []
        for kernel in (None, native):
            monkeypatch.setattr(backup_native_interfaces, "NATIVE", kernel)
            monkeypatch.setattr(backup_fwset, "NATIVE", kernel)
            scanner = backup_native_interfaces.NativeInterfaceScanner(budget)
            for start in range(0, len(data), chunk_size):
                scanner.consume_bytes(data[start:start + chunk_size])
            scanner.finish()
            outputs.append((scanner.rows, scanner.counts, scanner.skips))
        assert outputs[1] == outputs[0]


def test_native_interface_kernel_rejects_unbounded_inputs(native):
    with pytest.raises(ValueError, match="interface scan state"):
        native.scan_interface_boundaries(b"x" * (1024 * 1024 + 1), (0, -1, False, -1, False, False), b"")
    with pytest.raises(ValueError, match="interface scan state"):
        native.scan_interface_boundaries(b"(", (4097, -1, False, -1, False, False), b"")



@pytest.mark.parametrize("raw", [
    b"(:interfaces ())", b"(:InTeRfAcEs ( \v\t\r\n\f ))",
    b"(:interfaces (x))", b"(:interfaces(\n x))",
    b"(:interfacesX (x))", b"(prefix:interfaces (x))",
    b'(:comments (" :interfaces (x)"))',
    b"(prefix:interfaces (x) :interfaces (y))",
    b"(:interfaces ( ) :interfaces (x))",
])
def test_interface_prefilter_preserves_original_lexical_grammar(native, raw):
    import re

    expected = bool(re.search(rb"(?i)(?<![^\s()]):interfaces\s*\(\s*(?![\s)])", raw))
    assert backup_native_interfaces._has_marker(
        backup_native_interfaces._INTERFACES, raw.lower()
    ) == expected
    data = b"(:network_objects (: " + raw + b"))"
    state = (0, -1, False, -1, False, False)
    original_state, original_events, original_invalid = native.scan_interface_boundaries(data, state, b"")
    filtered_state, filtered_events, filtered_invalid = native.scan_interface_candidates(data, state, b"")
    assert filtered_state == original_state and filtered_invalid == original_invalid
    assert [kind for kind, _ in original_events] == [2, 0, 1]
    assert [kind for kind, _ in filtered_events] == ([2, 0, 1] if expected else [2, 3])
