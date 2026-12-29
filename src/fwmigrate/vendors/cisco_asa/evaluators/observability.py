"""Structured ASA logging commands, preserving each command's source order."""

import re

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from ..model.management import CiscoLoggingSetting
from ..sanitizer import sanitize_cisco_asa_source

_LEVELS = frozenset(
    "0 1 2 3 4 5 6 7 emergencies alerts critical errors warnings notifications informational debugging".split()
)
_DESTINATIONS = frozenset("asdm buffered console history mail monitor trap".split())


def parse_logging_setting(line: str, line_number: int) -> CiscoLoggingSetting:
    parts = line.split()
    negated = parts[0].lower() == "no"
    tokens = parts[1:] if negated else parts
    args = tokens[2:]
    lowered = [part.lower() for part in args]
    setting = tokens[1].lower() if len(tokens) > 1 else "unknown"
    safe = sanitize_raw_text(sanitize_cisco_asa_source(line))
    item = CiscoLoggingSetting(
        name=f"logging:{line_number}", setting_type=setting, negated=negated,
        raw_line=safe, raw_lines=[safe], source_order=line_number,
        source_attributes={"raw_command": safe}, extraction_status="EXTRACTED",
        requires_manual_review=False,
    )

    def mark(*fields: str) -> None:
        item.explicit_fields.update(fields)

    def partial() -> None:
        item.extraction_status = "PARTIAL"
        item.requires_manual_review = True
        item.review_reasons.append("Unsupported or malformed logging options")

    if setting == "enable" and not args:
        item.enabled = not negated
        mark("enabled")
    elif setting == "list" and args:
        item.list_name = args[0]
        mark("list_name")
        if negated and len(args) == 1:
            item.enabled = False
            mark("enabled")
        elif len(args) >= 3 and lowered[1] == "level" and lowered[2] in _LEVELS:
            item.criterion_type, item.criterion_level = "level", args[2]
            mark("criterion_type", "criterion_level")
            if len(args) == 5 and lowered[3] == "class":
                item.event_class = args[4]
                mark("event_class")
            elif len(args) != 3:
                partial()
        elif len(args) >= 3 and lowered[1] == "message":
            match = re.fullmatch(r"(\d+)(?:-(\d+))?", "".join(args[2:]))
            if match:
                item.criterion_type = "message"
                item.message_id_start, item.message_id_end = match.groups()
                mark("criterion_type", "message_id_start", "message_id_end")
            else:
                partial()
        else:
            partial()
    elif setting in _DESTINATIONS:
        if len(args) == 1:
            if lowered[0] in _LEVELS:
                item.severity = args[0]
                mark("severity")
            else:
                item.logging_list = args[0]
                mark("logging_list")
        elif not args and negated:
            item.enabled = False
            mark("enabled")
        else:
            partial()
    elif setting == "message" and args and args[0].isdigit():
        item.message_id_start = args[0]
        mark("message_id_start")
        if len(args) == 1:
            item.enabled = not negated
            mark("enabled")
        elif len(args) == 3 and lowered[1] == "level" and lowered[2] in _LEVELS:
            item.message_level = args[2]
            mark("message_level")
        elif len(args) == 2 and lowered[1] == "standby":
            item.standby_enabled = not negated
            mark("standby_enabled")
        else:
            partial()
    elif setting == "host" and len(args) >= 2:
        item.interface, item.host = args[:2]
        mark("interface", "host")
        index = 2
        while index < len(args):
            option = lowered[index]
            transport = re.fullmatch(r"(tcp|udp|6|17)(?:/(\d+))?", option)
            if transport:
                protocol, port = transport.groups()
                item.transport = {"6": "tcp", "17": "udp"}.get(protocol, protocol)
                mark("transport")
                if port:
                    if not 1 <= int(port) <= 65535:
                        partial()
                        break
                    item.port = int(port)
                    mark("port")
            elif option == "secure":
                item.secure = True
                mark("secure")
            elif option == "format" and index + 1 < len(args):
                index += 1
                item.format = args[index]
                mark("format")
            elif option == "reference-identity" and index + 1 < len(args):
                index += 1
                item.reference_identity = args[index]
                mark("reference_identity")
            else:
                partial()
                break
            index += 1
    elif setting == "facility" and len(args) == 1:
        item.facility = args[0]
        mark("facility")
    elif setting == "timestamp" and len(args) <= 1:
        item.timestamp = item.enabled = not negated
        if args:
            item.format = args[0]
            mark("format")
        mark("timestamp", "enabled")
    elif setting == "buffer-size" and len(args) == 1 and args[0].isdigit():
        item.buffer_size = int(args[0])
        mark("buffer_size")
    elif setting == "device-id" and args:
        item.device_id_type = lowered[0]
        item.device_id_value = " ".join(args[1:]) or None
        mark("device_id_type", "device_id_value")
    elif setting == "device-id" and negated and not args:
        item.enabled = False
        mark("enabled")
    else:
        partial()
    return item
