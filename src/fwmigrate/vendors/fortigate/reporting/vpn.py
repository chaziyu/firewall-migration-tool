"""Shared FortiGate VPN reporting helpers."""

from __future__ import annotations


def credential_presence(value: bool | None) -> str:
    return "Not explicitly configured" if value is None else "Yes" if value else "Explicitly unset"
