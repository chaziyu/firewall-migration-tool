"""Passive manifest inspection. No Java object deserialization or XML references."""
from __future__ import annotations

from xml.etree import ElementTree as ET

_ROOT = "com.cisco.nm.vms.provision.common.DeviceConfig"
_ENTRY = "com.cisco.nm.vms.provision.common.ArchiveFileEntry"
_KEY = "com.cisco.nm.vms.provision.common.ConfigurationKey"
_COMMANDS = {"show running-config", "show running-config all"}
MAX_MANIFEST_BYTES = 256 * 1024


def running_config_references(raw: bytes) -> tuple[str, ...]:
    """Recognize only explicitly paired command/file descriptors.

    The observed manifest field names are known, but actual pairing/reference
    encodings still require real-backup acceptance. Other structures fail closed.
    """
    if len(raw) > MAX_MANIFEST_BYTES:
        return ()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        return ()
    if "\x00" in text or "<!doctype" in text.casefold() or "<!entity" in text.casefold():
        return ()
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError):
        return ()
    if root.tag != _ROOT:
        return ()
    references = []
    # Only a single key and a single archive entry directly sharing a parent
    # establish a candidate. No positional joins across arbitrary XML branches.
    for parent in root.iter():
        keys = parent.findall(_KEY)
        entries = parent.findall(_ENTRY)
        if len(keys) != 1 or len(entries) != 1:
            continue
        command = keys[0].findall("__command")
        filenames = entries[0].findall("fileName")
        if len(command) != 1 or len(filenames) != 1:
            continue
        if len(command[0]) or len(filenames[0]):
            continue
        if (command[0].text or "").strip().casefold() not in _COMMANDS:
            continue
        name = (filenames[0].text or "").strip()
        if name and len(name) <= 1024 and not any(ord(c) < 32 for c in name):
            references.append(name)
    return tuple(dict.fromkeys(references))


def select_manifest_candidate(references: tuple[str, ...], prefix: str, members) -> str | None:
    """Resolve exact absolute-in-archive or revision-relative regular members only."""
    candidates = set()
    eligible = {member.path for member in members if member.kind == "other"}
    for name in references:
        if "\\" in name or ":" in name or name.startswith("/") or any(
            part in {"", ".", ".."} for part in name.split("/")
        ):
            return None
        matches = {path for path in (name, prefix + name) if path in eligible}
        if len(matches) != 1:
            return None
        candidates.update(matches)
    return next(iter(candidates)) if len(candidates) == 1 else None
