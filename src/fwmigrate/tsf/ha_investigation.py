"""Read explicit HA observations from archived CLI captures."""

from __future__ import annotations

import re

from fwmigrate.tsf.ha_fields import ha_value

_PROMPT = re.compile(r"^\s*>\s+(.+?)\s*$")


class HaReader:
    def __init__(self, source: str, observe):
        self.source = source
        self.observe = observe
        self.command = self.scope = ""
        self.capture = 0

    def feed(self, line: str, number: int) -> None:
        prompt = _PROMPT.match(line)
        if prompt:
            self.command = " ".join(prompt[1].lower().split())
            self.scope = ""
            if self.command in ("show high-availability all", "show high-availability state-synchronization"):
                self.capture += 1
            return
        if self.command not in ("show high-availability all", "show high-availability state-synchronization"):
            return
        label, sep, value = line.strip().partition(":")
        if not sep:
            return
        label, value = label.strip(), value.strip()
        if label in ("Local Information", "Peer Information"):
            self.scope = label
            return
        parsed = ha_value(label, value)
        if not parsed:
            return
        value, description = parsed
        self.observe({"Source": self.source, "Line": number, "Capture": self.capture,
                      "Command": self.command, "Scope": self.scope or "Unspecified",
                      "Field": label, "Value": value, **({"Description": description} if description else {})})
