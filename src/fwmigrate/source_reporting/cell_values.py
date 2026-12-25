"""Spreadsheet-safe source values without importing the workbook engine."""
from collections.abc import Mapping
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


def has_reported_value(value):
    """Match the frontend's value-presence rule before display serialization."""
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, Mapping):
        return any(has_reported_value(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(has_reported_value(item) for item in value)
    return True


def populated_column_indices(headers, rows, required=()):
    """Keep required headers and optional fields reported in at least one record."""
    pending = {i for i, name in enumerate(headers) if name not in required}
    for row in rows:
        if isinstance(row, Mapping):
            pending = {i for i in pending if not has_reported_value(row.get(headers[i]))}
        else:
            pending = {i for i in pending if not has_reported_value(row[i])}
        if not pending:
            break
    return tuple(i for i in range(len(headers)) if i not in pending)
