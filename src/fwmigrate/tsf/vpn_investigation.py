"""Find explicit VPN identifiers in archived operational tables."""

from __future__ import annotations

MAX_MATCHES = 500
IDENTIFIERS = ("Gateway", "Tunnel", "Tunnel ID", "Peer", "Peer IP")


class VpnInvestigation:
    def __init__(self, identifiers: dict, source: str = ""):
        if not isinstance(identifiers, dict) or not identifiers:
            raise ValueError("Select at least one VPN identifier.")
        if any(key not in IDENTIFIERS or not isinstance(value, str) or not value or len(value) > 128
               for key, value in identifiers.items()):
            raise ValueError("Invalid VPN identifier.")
        self.identifiers = identifiers
        self.source = source
        self.rows = []
        self.matches = 0

    def observe(self, kind: str, command: str, row: dict) -> None:
        if kind not in ("IKE SAs", "IPsec SAs", "VPN flows") or self.source and row["Source"] != self.source:
            return
        fields = dict(row["Fields"])
        if fields.get("Peer IP"):
            fields["Peer"] = fields["Peer IP"]
        if kind == "VPN flows" and fields.get("Name"):
            fields["Tunnel"] = fields["Name"]
        strong = [key for key in ("Tunnel", "Gateway", "Tunnel ID")
                  if key in self.identifiers and fields.get(key)]
        if any(fields[key] != self.identifiers[key] for key in strong):
            return
        peer = self.identifiers.get("Peer") or self.identifiers.get("Peer IP")
        peer_match = bool(peer and fields.get("Peer") == peer)
        if not strong and (any(key in self.identifiers for key in ("Tunnel", "Gateway", "Tunnel ID")) or not peer_match):
            return
        shared = strong + (["Peer"] if peer_match else [])
        discrepancy = bool(strong and peer and fields.get("Peer") and not peer_match)
        self.matches += 1
        if len(self.rows) < MAX_MATCHES:
            self.rows.append({**row, "Kind": kind, "Command": command, "Matched identifiers": shared,
                              **({"Peer discrepancy": True} if discrepancy else {})})

    def result(self) -> dict:
        return {"rows": self.rows, "matches": self.matches, "omitted": self.matches - len(self.rows),
                "note": "Identifier matches are candidates. Captures may differ and repeated identifiers may be ambiguous."}
