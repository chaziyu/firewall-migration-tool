"""Spreadsheet-safe source values without importing the workbook engine."""
from re import compile as compile_regex

_XML_UNSAFE = compile_regex(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")

_FORMULA_PREFIX_CHARS = frozenset("=+-@\t\r\n ")
_FORMULA_PREFIX_PRINTABLE = frozenset("=+-@ ")


def excel_safe_value(value):
    """Make XML-prohibited characters visible and prevent source formulas."""
    if type(value) is not str and not isinstance(value, str):
        return value
    if not value:
        return value
    if value.isprintable():
        if value[0] in _FORMULA_PREFIX_PRINTABLE and value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value
        return value
    if _XML_UNSAFE.search(value) is not None:
        value = _XML_UNSAFE.sub(lambda match: f"\\u{ord(match.group()):04x}", value)
    first = value[0]
    if first in _FORMULA_PREFIX_CHARS and (
        first in ("\t", "\r", "\n") or value.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + value
    return value
