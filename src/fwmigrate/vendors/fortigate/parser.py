"""Entry points for the native FortiGate parsers."""

from fwmigrate.native_runtime import extension_reference, load_extension

from .compact_ast import CompactFortiGateTree
from .tokenizer import TokenizerError

_MODULE = "fwmigrate.vendors.fortigate._fortigate_native"
_fortigate_native = extension_reference(_MODULE)


class ParserError(Exception):
    """Raised when FortiGate CLI structure is malformed."""


def parse_fortigate_config(text: str) -> CompactFortiGateTree:
    # Resolve again after asynchronous WASM package installation. A missing
    # required extension must never select a different grammar.
    native = _fortigate_native or load_extension(_MODULE)
    capsule = native.parse_fortigate_compact(text, TokenizerError, ParserError)
    return CompactFortiGateTree(native, capsule)
