"""Safe PAN-OS CLI value and path serialization."""

import re


def _v(value):
    text = "" if value is None else str(value)
    if any((ord(char) < 32 and char != "\n") or 127 <= ord(char) <= 159
           or char in "\u2028\u2029" for char in text):
        raise ValueError("CLI value contains an unsafe control character; correct the source value before rendering")
    if re.fullmatch(r"[A-Za-z0-9_./:@+-]+", text):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def _serialize(path):
    return "set " + " ".join(value if value in {"[", "]"} else _v(value) for value in path)
