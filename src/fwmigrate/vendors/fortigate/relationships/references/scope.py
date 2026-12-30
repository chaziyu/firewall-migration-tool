"""FortiGate source ownership and reference visibility rules."""

from __future__ import annotations

from ...model.common.scope import FGSourceScope, source_scope


def reference_scope_for(obj, *, interface: bool = False) -> FGSourceScope:
    """Return visibility scope, keeping interface ownership separate from CLI location."""
    lexical = getattr(obj, "source_scope", None)
    if lexical is None:
        cli_scope = getattr(obj, "cli_scope", "vdom")
        cli_vdom = getattr(obj, "cli_vdom", getattr(obj, "vdom", None))
        lexical = source_scope(cli_scope, None if cli_scope == "global" else cli_vdom)
    if interface:
        if lexical.kind == "unknown":
            return lexical
        owner = getattr(obj, "vdom", None)
        if lexical.kind == "global" and "vdom" not in getattr(obj, "explicit_fields", set()):
            return FGSourceScope(kind="unknown")
        return source_scope("vdom", owner) if owner else FGSourceScope(kind="unknown")
    return lexical


def owned_vdom(obj) -> str | None:
    """Return an established VDOM owner, including explicit interface ownership."""
    from ...model.network.interface import FGInterface

    return reference_scope_for(obj, interface=isinstance(obj, FGInterface)).vdom


__all__ = ["owned_vdom", "reference_scope_for"]
