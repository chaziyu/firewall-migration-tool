from __future__ import annotations

import re
from dataclasses import dataclass

from ..nodes import CommandNode, FortiGateConfigTree
from .section_index import SectionIndex


_CONFIG_VERSION = re.compile(
    r"^#config-version=([^-\s]+)-(\d+\.\d+\.\d+)-FW-(build\d+)(?:-|:|$)"
)
_SERIAL_HEADER = re.compile(r"^#serial_number=([A-Za-z0-9]+)")


@dataclass(frozen=True, slots=True)
class FortiGateSourceMetadata:
    fortios_version: str | None = None
    hardware_model: str | None = None
    firmware_build: str | None = None
    serial_number: str | None = None
    native_backup_vdoms: tuple[str, ...] = ()


def _native_backup_vdoms(tree, index, firmware_build):
    """Recognize native snapshot structure, not cryptographic proof of completeness.

    Require matching backup headers and scoped configuration sections. A
    version-only header, CLI fragment, ambiguous section or VDOM-only backup
    without explicit ownership cannot justify omitted VPN settings.
    """
    if (not firmware_build or not tree.configs
            or getattr(tree, "has_top_level_unknown_commands", False)
            or tree.unknown_commands):
        return ()
    first_line = min(node.start_line_number or 0 for node in tree.configs)
    headers = {}
    for comment in tree.comments:
        key, separator, value = comment.value.partition("=")
        if key not in {"#config-version", "#conf_file_ver", "#buildno", "#global_vdom"}:
            continue
        if not separator or key in headers or not comment.line_number or comment.line_number >= first_line:
            return ()
        headers[key] = value
    if len(headers) != 4 or headers["#global_vdom"] != "1":
        return ()
    if not re.fullmatch(r"[0-9]+", headers["#conf_file_ver"]):
        return ()
    if headers["#buildno"] != firmware_build.removeprefix("build"):
        return ()
    mode = re.search(r"(?:^|:)vdom=([01])(?=:|$)", headers["#config-version"])
    if mode is None:
        return ()

    index = index if index is not None else SectionIndex.build(tree)
    multi = mode.group(1) == "1"
    if multi:
        if not all(node.name in {"global", "vdom"} for node in tree.configs):
            return ()
        if not any(node.name == "vdom" for node in tree.configs):
            return ()
    elif any(node.name in {"global", "vdom"} for node in tree.configs):
        return ()

    def sections(name, vdom, *, global_section=False):
        expected_path = (("global", name) if multi and global_section else
                         ("vdom", vdom, name) if multi else (name,))
        return tuple(entry.node for entry in index.by_name.get(name, ())
                     if entry.cli_path == expected_path and not entry.parent_objects)

    for name in ("system global", "system interface"):
        rows = sections(name, "root", global_section=True)
        if len(rows) != 1 or not rows[0].end_line_number:
            return ()

    scopes = {entry.vdom for entry in index.by_name.get("vpn ipsec phase1-interface", ())
              if entry.vdom is not None}
    inferred = []
    for vdom in sorted(scopes):
        if not multi and vdom != "root":
            continue
        rows = [sections(name, vdom) for name in (
            "firewall address", "firewall policy",
            "vpn ipsec phase1-interface", "vpn ipsec phase2-interface",
        )]
        if any(len(nodes) != 1 or not nodes[0].end_line_number for nodes in rows):
            continue
        # A backup table is a snapshot of distinct edits, not a sequence of
        # patch operations. Never promote defaults for repeated or edited
        # VPN tables, nested constructs or unsupported commands.
        valid = True
        for nodes in rows[2:]:
            node = nodes[0]
            if (node.commands or node.children or not node.edits
                    or len({edit.name for edit in node.edits}) != len(node.edits)
                    or any(not edit.end_line_number or edit.children or any(
                        not isinstance(command, CommandNode) or command.operation != "set"
                        for command in edit.commands) for edit in node.edits)):
                valid = False
                break
        if valid:
            inferred.append(vdom)
    return tuple(inferred)


def capture_source_metadata(tree: FortiGateConfigTree, *, index=None) -> FortiGateSourceMetadata:
    fortios_version: str | None = None
    hardware_model: str | None = None
    firmware_build: str | None = None
    serial_number: str | None = None

    for comment in tree.comments:
        if fortios_version is None:
            match = _CONFIG_VERSION.match(comment.value)
            if match:
                hardware_model = match.group(1)
                fortios_version = match.group(2)
                firmware_build = match.group(3)
        if serial_number is None:
            sn_match = _SERIAL_HEADER.match(comment.value)
            if sn_match:
                serial_number = sn_match.group(1)

    return FortiGateSourceMetadata(
        fortios_version=fortios_version,
        hardware_model=hardware_model,
        firmware_build=firmware_build,
        serial_number=serial_number,
        native_backup_vdoms=_native_backup_vdoms(tree, index, firmware_build),
    )
