from __future__ import annotations

import re


def _port_tokens(
    raw: str | None,
) -> list[str]:
    if not raw:
        return []

    return [
        token
        for token in raw.replace(
            ",",
            " ",
        ).split()
        if token
    ]


def parse_service_ports(raw: str | None) -> tuple[tuple[tuple[str, str | None], ...], tuple[str, ...]]:
    """Parse source destination/source port constraints without broadening bad input."""
    parsed = []
    malformed = []
    for token in _port_tokens(raw):
        try:
            parsed.append(_parse_port_token(token))
        except ValueError:
            malformed.append(token)
    return tuple(parsed), tuple(malformed)

def _parse_port_token(
    token: str,
) -> tuple[
    str,
    str | None,
]:
    """
    FortiGate port syntax may contain:

        443
        8000-8080
        443:1024-65535

    Keep destination and source constraints separate.
    """

    if token.count(":") > 1:
        raise ValueError(f"invalid port token {token!r}")
    destination, separator, source = token.partition(":")
    _validate_port_range(destination)
    if separator:
        _validate_port_range(source)
    return destination, source if separator else None


def _validate_port_range(value: str) -> None:
    if not re.fullmatch(r"\d+(?:-\d+)?", value):
        raise ValueError(f"invalid port range {value!r}")
    endpoints = [int(part) for part in value.split("-")]
    if any(port > 65535 for port in endpoints) or endpoints[0] > endpoints[-1]:
        raise ValueError(f"invalid port range {value!r}")
