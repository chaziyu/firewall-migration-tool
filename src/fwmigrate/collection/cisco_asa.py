"""Cisco ASA configuration collection over SSH."""

from __future__ import annotations

import re

from fwmigrate.vendors.cisco_asa.sanitizer import sanitize_cisco_asa_source
from .contracts import CollectedSource, CollectionError, CollectionPart, CollectionStatus, SSH_FIELDS, validate_connection


def _default_connection_factory(**kwargs):
    try:
        from netmiko import ConnectHandler
    except ImportError as exc:
        raise CollectionError("Live collection requires the collection extra (netmiko).") from exc
    return ConnectHandler(**kwargs)


def _connect(options, connection_factory=_default_connection_factory):
    return connection_factory(
        device_type="cisco_asa", host=options["host"], port=options["port"],
        username=options["username"], password=options["password"],
        conn_timeout=15, auth_timeout=15, banner_timeout=15,
        ssh_strict=True, system_host_keys=True,
    )


def _read_command(connection, command, timeout):
    output = connection.send_command(command, read_timeout=timeout)
    if re.search(r"(?im)^\s*(?:%|ERROR\b|Invalid (?:input|command)\b|Command (?:authorization failed|rejected)\b|Authorization (?:failed|denied)\b|Permission denied\b|Access denied\b)", output):
        raise CollectionError("The device rejected a collection command.")
    return output


def _mode(output):
    matches = re.findall(r"(?im)^\s*(?:security\s+)?context\s+mode\s*:\s*(single|multiple)\b", output)
    if not matches:
        matches = re.findall(r"(?im)^\s*(single|multiple)\s+context\s+mode\b", output)
    if len(set(value.lower() for value in matches)) != 1:
        raise CollectionError("The device did not report a clear ASA context mode.")
    return matches[0].lower() == "multiple"


def _prompt(connection):
    refresh = getattr(connection, "set_base_prompt", None)
    if callable(refresh):
        refresh()
        find = getattr(connection, "find_prompt", None)
        return str(find() if callable(find) else connection.base_prompt)
    return str(connection.find_prompt())


def _verify_context(connection, context):
    prompt = _prompt(connection).strip()
    if context == "single":
        valid = bool(prompt and prompt.endswith((">", "#")))
    elif context == "system":
        valid = bool(re.search(r"(?:^|[/\s])system(?:[/\s]*[>#])?$", prompt, re.I))
    else:
        valid = bool(re.search(rf"(?:^|[/\s]){re.escape(context)}(?:[/\s]*[>#])?$", prompt, re.I))
    if not valid:
        raise CollectionError("The device execution context could not be verified.")
    return prompt


def _switch(connection, context):
    command = "changeto system" if context == "system" else f"changeto context {context}"
    _read_command(connection, command, 30)
    _verify_context(connection, context)


def _context_inventory(output):
    """Extract context names from both quoted status rows and the tabular inventory."""
    names = []
    for match in re.finditer(r'(?im)^\s*Context\s+["\']([^"\']+)["\']', output):
        names.append(match.group(1))
    if names:
        return names
    for line in output.splitlines():
        match = re.match(r"^\s*([A-Za-z0-9_.-]+)\*(?:\s|$)", line)
        if not match:
            match = re.match(r"^\s*([A-Za-z0-9_.-]+)\s+(?:\d+\b|\S+\s+\S+)", line)
        if match and match.group(1).lower() not in {"context", "name", "class", "interfaces", "mode"}:
            names.append(match.group(1))
    return names


def _declared_contexts(system):
    names = re.findall(r"(?im)^\s*context\s+([A-Za-z0-9_.-]+)(?:\s|$)", system)
    admin = re.findall(r"(?im)^\s*admin-context\s+([A-Za-z0-9_.-]+)\s*$", system)
    return names, admin[0] if len(set(admin)) == 1 and admin else None


def _validate_config(output):
    if not output.strip():
        raise CollectionError("The device returned an empty configuration.")
    if re.search(r"(?i)<---\s*more\s*--->|--\s*more\s*--|\x1b\[[0-9;?]*[A-Za-z]", output):
        raise CollectionError("The device configuration capture was incomplete.")
    if re.search(r"(?im)^\s*(?:%|ERROR\b|Invalid (?:input|command)\b|Command (?:authorization failed|rejected)\b|Authorization (?:failed|denied)\b|Permission denied\b|Access denied\b)", output):
        raise CollectionError("The device rejected a configuration read.")
    meaningful = [line.strip() for line in output.splitlines() if line.strip() and not line.lstrip().startswith(("!", ":"))]
    if not meaningful or not any(re.match(r"(?i)(?:ASA\s+Version\b|hostname\b|interface\b|context\b|object(?:-group)?\b|access-list\b|route\b|crypto\b|failover\b|username\b|same-security-traffic\b)", line) for line in meaningful):
        raise CollectionError("The device configuration capture did not contain recognizable ASA configuration.")
    return output.rstrip() + "\n"


def _is_timeout(exc):
    return "timeout" in type(exc).__name__.lower()


def _read_with_retry(connection, command, timeout, context):
    try:
        return _read_command(connection, command, timeout)
    except Exception as exc:
        if not _is_timeout(exc):
            raise
        # Retry once only after transport/session recovery and independent context verification.
        try:
            connection.clear_buffer()
            _verify_context(connection, context)
            return _read_command(connection, command, timeout)
        except Exception:
            raise CollectionError("The device configuration read timed out.") from exc


def _metadata_from_show_version(output):
    version = re.search(r"(?im)^\s*(?:Cisco\s+)?Adaptive Security Appliance Software Version\s+([A-Za-z0-9()._-]+)", output)
    platform = re.search(r"(?im)^\s*(?:Hardware:\s*|Model:\s*)(ASA[\w.-]+)", output)
    result = {}
    if version:
        result["software_version"] = version.group(1)
    if platform:
        result["platform"] = platform.group(1)
    return result


def _metadata_from_firewall(output):
    match = re.search(r"(?im)^\s*Firewall mode:\s*(routed|router|transparent)\b", output)
    if not match:
        return None
    return "Transparent" if match.group(1).lower() == "transparent" else "Routed"


def _metadata_from_failover(output):
    group_rows = {}
    active_group = None
    for line in output.splitlines():
        group = re.match(r"(?i)^\s*Group\s+(\d+)(?:\s+(?:State:\s*)?(Active|Standby))?\b", line)
        if group:
            active_group = group.group(1)
            if group.group(2):
                group_rows.setdefault(active_group, []).append(group.group(2).title())
            continue
        peer = re.match(r"(?i)^\s*(This host|Other host):\s*(Primary|Secondary)\s*-\s*(Active|Standby)\b", line)
        if peer and active_group is not None:
            group_rows.setdefault(active_group, []).append(f"{peer.group(2).title()} {peer.group(3).title()}")
    if group_rows:
        return "; ".join(f"Group {number}: {', '.join(states)}" for number, states in group_rows.items())[:256]
    peers = re.findall(r"(?im)^\s*(This host|Other host):\s*(Primary|Secondary)\s*-\s*(Active|Standby)\b", output)
    if peers:
        return "; ".join(f"{role}: {state}" for _, role, state in peers)[:256]
    if re.search(r"(?im)^\s*Failover Off\s*$", output):
        return "Off"
    return None


def _optional_read(connection, command, warnings, context):
    if getattr(connection, "_asa_session_unrecoverable", False):
        return None
    try:
        return _read_command(connection, command, 30)
    except Exception:
        warnings.append(f"Optional ASA metadata command {command} was unavailable.")
        try:
            connection.clear_buffer()
            _verify_context(connection, context)
        except Exception:
            connection._asa_session_unrecoverable = True
        return None


class CiscoASACollector:
    vendor_id = "cisco_asa"
    method = "ssh"
    fields = SSH_FIELDS

    def __init__(self, connection_factory=None):
        self._connection_factory = _default_connection_factory if connection_factory is None else connection_factory

    def validate_options(self, connection):
        return validate_connection(connection, port=22)

    def test_connection(self, options):
        connection = _connect(options, self._connection_factory)
        try:
            multi = _mode(_read_command(connection, "show mode", 30))
            if not multi:
                _validate_config(_read_command(connection, "show running-config", 60))
                return
            _switch(connection, "system")
            inventory = _context_inventory(_read_command(connection, "show context", 30))
            system = _validate_config(_read_command(connection, "show running-config", 60))
            declared, admin = _declared_contexts(system)
            names = set(declared)
            if admin:
                names.add(admin)
            if (not names or len(declared) != len(names) or set(inventory) != names
                    or len(inventory) != len(set(inventory))):
                raise CollectionError("ASA context inventory could not be verified.")
        finally:
            connection.disconnect()

    def collect(self, options) -> CollectedSource:
        connection = _connect(options, self._connection_factory)
        parts = []
        warnings = []
        sections = []
        metadata = {}
        multi_context = False
        try:
            multi_context = _mode(_read_command(connection, "show mode", 30))
            if not multi_context:
                content = _validate_config(_read_with_retry(connection, "show running-config", 60, "single"))
                parts.append(CollectionPart("running-config", "SUCCESS", True, 1))
                sections.append(content)
                firewall = _optional_read(connection, "show firewall", warnings, "single")
                if firewall is not None:
                    mode = _metadata_from_firewall(firewall)
                    if mode:
                        metadata["firewall_mode"] = mode
                    else:
                        warnings.append("ASA firewall mode output was not recognized.")
                version = _optional_read(connection, "show version", warnings, "single")
                if version is not None:
                    metadata.update(_metadata_from_show_version(version))
                failover = _optional_read(connection, "show failover", warnings, "single")
                if failover is not None:
                    state = _metadata_from_failover(failover)
                    if state:
                        metadata["failover_state"] = state
                    else:
                        warnings.append("ASA failover state output was not recognized.")
            else:
                _switch(connection, "system")
                inventory_output = _read_command(connection, "show context", 30)
                inventory = _context_inventory(inventory_output)
                system = _validate_config(_read_with_retry(connection, "show running-config", 60, "system"))
                declared, admin = _declared_contexts(system)
                expected = set(declared)
                if admin:
                    expected.add(admin)
                context_order = list(dict.fromkeys(declared + ([admin] if admin else [])))
                inventory_set = set(inventory)
                if (not expected or not inventory or inventory_set != expected
                        or len(inventory) != len(inventory_set) or len(declared) != len(expected)):
                    parts.append(CollectionPart("contexts", "FAILED", False, len(inventory), "CONTEXT_INVENTORY_MISMATCH"))
                    warnings.append("ASA context inventory does not match the system configuration.")
                else:
                    parts.append(CollectionPart("contexts", "SUCCESS", True, len(inventory)))
                parts.append(CollectionPart("system/running-config", "SUCCESS", True, 1))
                sections.extend(("changeto system", system))
                sections.extend(f"! fwmigrate-context-inventory: {name}\n" for name in inventory)
                version = _optional_read(connection, "show version", warnings, "system")
                if version is not None:
                    metadata.update(_metadata_from_show_version(version))
                failover = _optional_read(connection, "show failover", warnings, "system")
                if failover is not None:
                    state = _metadata_from_failover(failover)
                    if state:
                        metadata["failover_state"] = state
                    else:
                        warnings.append("ASA failover state output was not recognized.")
                for context in context_order:
                    try:
                        _switch(connection, context)
                        content = _validate_config(_read_with_retry(connection, "show running-config", 60, context))
                    except Exception:
                        try:
                            _switch(connection, "system")
                        except Exception as recovery_error:
                            raise CollectionError("The ASA session could not recover to system context.") from recovery_error
                        warnings.append(f"Could not verify or collect context {context}.")
                        parts.append(CollectionPart(f"context/{context}/running-config", "FAILED", False, 0, "CONTEXT_READ_FAILED"))
                        continue
                    sections.extend((f"changeto context {context}", content))
                    parts.append(CollectionPart(f"context/{context}/running-config", "SUCCESS", True, 1))
                    firewall = _optional_read(connection, "show firewall", warnings, context)
                    if firewall is not None:
                        mode = _metadata_from_firewall(firewall)
                        if mode:
                            existing = metadata.get("firewall_mode")
                            metadata["firewall_mode"] = mode if existing in (None, mode) else "Mixed"
                        else:
                            warnings.append(f"ASA firewall mode output was not recognized for context {context}.")
                    _switch(connection, "system")
        finally:
            connection.disconnect()
        content = "\n".join(sections)
        if not content.strip():
            raise CollectionError("The device returned an empty configuration.")
        if len(content.encode("utf-8")) > 25_000_000:
            raise CollectionError("The device configuration exceeds the size limit.")
        incomplete = any(not part.complete for part in parts)
        return CollectedSource("cisco_asa", sanitize_cisco_asa_source(content), "live-cisco-asa.cfg", "ssh",
                               CollectionStatus.PARTIAL if incomplete else CollectionStatus.SUCCESS,
                               {"multi_context": multi_context, **metadata}, tuple(parts), tuple(warnings))
