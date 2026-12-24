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
    # XStream serializes the map as adjacent key/value elements. Pair only
    # immediate siblings in key-then-entry order within the same map.
    for parent in root.iter():
        children = list(parent)
        for key, entry in zip(children, children[1:]):
            if parent.tag != "map" or key.tag != _KEY or entry.tag != _ENTRY:
                continue
            command = key.findall("__command")
            filenames = entry.findall("fileName")
            if len(command) != 1 or len(filenames) != 1 or len(command[0]) or len(filenames[0]):
                continue
            if (command[0].text or "").strip().casefold() not in _COMMANDS:
                continue
            name = (filenames[0].text or "").strip()
            if name and len(name) <= 1024 and not any(ord(c) < 32 for c in name):
                references.append(name)
        # Older synthetic and observed single-pair forms remain supported.
        keys, entries = parent.findall(_KEY), parent.findall(_ENTRY)
        if len(keys) == len(entries) == 1:
            command, filenames = keys[0].findall("__command"), entries[0].findall("fileName")
            if (len(command) == len(filenames) == 1 and not len(command[0]) and not len(filenames[0])
                    and (command[0].text or "").strip().casefold() in _COMMANDS):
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
