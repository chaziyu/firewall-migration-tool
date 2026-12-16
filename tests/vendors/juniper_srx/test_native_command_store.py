from __future__ import annotations

import os

import pytest

from fwmigrate.native_runtime import load_extension
from fwmigrate.vendors.juniper_srx.tokenizer import JuniperSetTokenizer, JunosCommand, JunosOperation


@pytest.mark.native
def test_juniper_native_command_store_prefix_and_batch() -> None:
    if os.environ.get("FWMIGRATE_NATIVE_MODE") == "off":
        pytest.skip("Native Juniper command store is covered by the required-native job")
    native = load_extension("fwmigrate.vendors.juniper_srx._juniper_native")
    assert native is not None

    content = "\n".join((
        "set system host-name srx-edge",
        "set security address-book global address web-1 10.0.0.1/32",
        "set security address-book global address web-2 10.0.0.2/32",
        "set security policies from-zone trust to-zone untrust policy p1 match source-address web-1",
        "deactivate security policies from-zone trust to-zone untrust policy p1",
    ))
    store = native.build_command_store(content)
    assert native.store_memory_usage_bytes(store) > 0

    addr_indices = native.query_prefix(store, ("set", "security", "address-book", "global"))
    assert addr_indices == [1, 2]

    deep_indices = native.query_prefix(
        store,
        ("set", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy", "p1", "match"),
    )
    assert deep_indices == [3]

    batch = native.get_commands_batch(store, addr_indices)
    assert batch == [
        (2, ["set", "security", "address-book", "global", "address", "web-1", "10.0.0.1/32"]),
        (3, ["set", "security", "address-book", "global", "address", "web-2", "10.0.0.2/32"]),
    ]


def test_junos_command_dataclass_and_token_interning() -> None:
    cmd = JunosCommand(operation="set", tokens=["set", "system", "host-name", "fw1"], line_number=1)
    assert cmd.operation is JunosOperation.SET

    toks = JuniperSetTokenizer().tokenize(
        "set security address-book global address a1 10.0.0.1/32\n"
        "set security address-book global address a2 10.0.0.2/32\n"
    )
    assert toks[0].tokens[1] is toks[1].tokens[1]
