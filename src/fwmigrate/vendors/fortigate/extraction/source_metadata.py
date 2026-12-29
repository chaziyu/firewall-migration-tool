from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass

from ..nodes import CommandNode, FortiGateConfigTree
from .section_index import SectionIndex

_CONFIG_VERSION = re.compile(
    r"^#\s*config-version\s*=\s*([^-\s]+)-(\d+\.\d+\.\d+)-FW-(build\d+)(?:-|:|$)"
)
_SERIAL_HEADER = re.compile(r"^#serial_number=([A-Za-z0-9]+)")


@dataclass(frozen=True, slots=True)
class FortiGateSourceMetadata:
    fortios_version: str | None = None
    hardware_model: str | None = None
    firmware_build: str | None = None
    serial_number: str | None = None
    native_backup_vdoms: tuple[str, ...] = ()
    vpn_snapshot_records: tuple[tuple[str, str, str], ...] = ()
    native_backup_rejections: tuple[tuple[str, str, str], ...] = ()


_HEADER = re.compile(r"^#\s*(config-version|conf_file_ver|buildno|global_vdom)\s*=\s*(.*?)\s*$")
_VPN_TABLES = (("vpn ipsec phase1-interface", "ipsec_phase1"),
               ("vpn ipsec phase2-interface", "ipsec_phase2"))


def _native_backup_evidence(tree, index, firmware_build):
    """Return scoped snapshot evidence and non-secret rejection reasons.

    Structural recognition cannot prove a file is unedited. Only closed,
    unique native VPN records with corroborating backup evidence qualify.
    """
    def rejected(reason):
        return (), (), (("source", "backup", reason),)

    if not firmware_build:
        return rejected("missing or invalid firmware header")
    if not tree.configs:
        return rejected("no configuration sections")
    if getattr(tree, "has_top_level_unknown_commands", False) or tree.unknown_commands:
        return rejected("top-level commands outside native configuration sections")
    first_line = min(node.start_line_number or 0 for node in tree.configs)
    headers = {}
    for comment in tree.comments:
        match = _HEADER.fullmatch(comment.value)
        if not match:
            continue
        key, value = match.groups()
        if key in headers or not comment.line_number or comment.line_number >= first_line:
            return rejected("duplicate or misplaced " + key + " header")
        headers[key] = value
    if not re.fullmatch(r"[0-9]+", headers.get("conf_file_ver", "")):
        return rejected("missing or invalid conf_file_ver header")
    build = headers.get("buildno")
    scope = headers.get("global_vdom")
    if build is not None and (not re.fullmatch(r"[0-9]+", build)
                              or int(build) != int(firmware_build.removeprefix("build"))):
        return rejected("conflicting or invalid buildno header")
    if scope not in (None, "0", "1") or (scope is None and build is None):
        return rejected("missing or invalid backup scope evidence")
    mode = re.search(r"(?:^|:)vdom=([01])(?=:|$)", headers.get("config-version", ""))
    if mode is None:
        return rejected("missing or unsupported VDOM mode in firmware header")
    multi = mode.group(1) == "1"
    wrappers = {node.name for node in tree.configs}
    if multi:
        if not wrappers <= {"global", "vdom"} or "vdom" not in wrappers:
            return rejected("multi-VDOM backup lacks explicit scoped layout")
        if scope is None:
            return rejected("multi-VDOM backup scope header missing")
        if scope == "0" and ("global" in wrappers or len({
                edit.name for node in tree.configs if node.name == "vdom" for edit in node.edits
        }) != 1):
            return rejected("VDOM-only backup has ambiguous ownership")
    elif scope == "0" or wrappers & {"global", "vdom"}:
        return rejected("single-VDOM backup has conflicting scope")

    index = index if index is not None else SectionIndex.build(tree)
    context_names = ("firewall address", "firewall policy", "system settings", "router static")
    evidence_names = (*context_names, "system interface", "system global", *(name for name, _ in _VPN_TABLES))
    by_cli_path: dict[tuple[str, tuple[str, ...]], list] = {}
    for name in evidence_names:
        for entry in index.by_name.get(name, ()):
            if not entry.parent_objects:
                by_cli_path.setdefault((name, entry.cli_path), []).append(entry.node)

    def sections(name, vdom, *, global_section=False):
        expected_path = (("global", name) if multi and global_section else
                         ("vdom", vdom, name) if multi else (name,))
        return tuple(by_cli_path.get((name, expected_path), ()))

    def unique_closed(nodes):
        return len(nodes) == 1 and bool(nodes[0].end_line_number)

    # A global backup must contain its interface inventory. A VDOM-only
    # backup has no global inventory; existing gateway/egress checks still
    # decide whether that VPN can be planned.
    if scope != "0":
        if not unique_closed(sections("system interface", "root", global_section=True)):
            return rejected("missing, duplicate or unclosed system interface table")
        globals_ = sections("system global", "root", global_section=True)
        if globals_ and not unique_closed(globals_):
            return rejected("duplicate or unclosed system global section")

    scopes = {entry.vdom for name, _ in _VPN_TABLES
              for entry in index.by_name.get(name, ()) if entry.vdom is not None}
    if not scopes:
        return rejected("no scoped route-based VPN tables")
    inferred, records, issues = [], [], []
    for vdom in sorted(scopes):
        # Corroborate that this is a scoped backup, not a VPN-only CLI
        # snippet. Neither unrelated firewall table alone is mandatory.
        context = [sections(name, vdom) for name in context_names]
        if not any(unique_closed(nodes) for nodes in context):
            issues.append((vdom, "backup", "no corroborating scoped configuration section"))
            continue
        tables = [(name, kind, sections(name, vdom)) for name, kind in _VPN_TABLES]
        if any(not unique_closed(nodes) for _, _, nodes in tables):
            for name, _, nodes in tables:
                if not unique_closed(nodes):
                    issues.append((vdom, name, "missing, duplicate or unclosed VPN table"))
            continue
        scope_valid = True
        for name, kind, nodes in tables:
            node = nodes[0]
            if node.commands or node.children or not node.edits:
                issues.append((vdom, name, "VPN table is not a native edit snapshot"))
                scope_valid = False
                continue
            counts = Counter(edit.name for edit in node.edits)
            for edit in node.edits:
                if (counts[edit.name] != 1 or not edit.end_line_number or edit.children
                        or any(not isinstance(command, CommandNode) or command.operation != "set"
                               for command in edit.commands)):
                    scope_valid = False
                    issues.append((vdom, name, "ambiguous or non-snapshot VPN edit: " + edit.name))
                    continue
                records.append((vdom, kind, edit.name))
        if scope_valid:
            inferred.append(vdom)
    return tuple(inferred), tuple(records), tuple(issues)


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

    scopes, records, issues = _native_backup_evidence(tree, index, firmware_build)
    return FortiGateSourceMetadata(
        fortios_version=fortios_version,
        hardware_model=hardware_model,
        firmware_build=firmware_build,
        serial_number=serial_number,
        native_backup_vdoms=scopes,
        vpn_snapshot_records=records,
        native_backup_rejections=issues,
    )
