"""Match archived routing rows within their captured virtual router."""

from __future__ import annotations

import heapq
import ipaddress

MAX_MATCHES = 500


class RouteLookup:
    def __init__(self, address: str, router: str = ""):
        if "%" in address or "/" in address:
            raise ValueError("Enter a single IPv4 or IPv6 address.")
        try:
            self.address = ipaddress.ip_address(address)
        except ValueError as exc:
            raise ValueError("Enter a single IPv4 or IPv6 address.") from exc
        self.router = router
        self.matches = 0
        self._rows = []

    def observe(self, kind: str, command: str, row: dict) -> None:
        if kind != "Routes":
            return
        fields = row["Fields"]
        if self.router and fields.get("Virtual router") != self.router:
            return
        try:
            network = ipaddress.ip_network(fields["Destination"], strict=False)
        except (KeyError, ValueError):
            return
        if network.version != self.address.version or self.address not in network:
            return
        self.matches += 1
        item = (network.prefixlen, self.matches, {**row, "Command": command})
        if len(self._rows) < MAX_MATCHES:
            heapq.heappush(self._rows, item)
        else:
            heapq.heappushpop(self._rows, item)

    def result(self) -> dict:
        rows = [{**row, "Prefix length": length} for length, _, row in
                sorted(self._rows, key=lambda item: (-item[0], item[1]))]
        return {"rows": rows, "matches": self.matches, "omitted": self.matches - len(rows)}
