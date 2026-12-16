"""ASA vpn command evaluation."""

from __future__ import annotations

from typing import List



class VPNEvaluator:

    def _parse_crypto_map_line(self, line: str, line_number: int, dynamic: bool = False) -> None:
        from .vpn_handlers.ike_ipsec import _parse_crypto_map_line
        return _parse_crypto_map_line(self, line, line_number, dynamic)

    def _parse_ike_child(self, kind: str, lines: List[str], index: int) -> None:
        from .vpn_handlers.ike_ipsec import _parse_ike_child
        return _parse_ike_child(self, kind, lines, index)

    def _parse_source_only_records(self, lines: List[str]) -> set[int]:
        from .vpn_handlers.source_only import _parse_source_only_records
        return _parse_source_only_records(self, lines)

    def _parse_trustpoint_block(self, lines: List[str], index: int) -> None:
        from ..parser_mpf import _parse_trustpoint_block
        return _parse_trustpoint_block(self, lines, index)

    def _parse_certificate_chain(self, lines: List[str], i: int, line: str, line_number: int, certificate) -> int:
        from .vpn_handlers.ike_ipsec import _parse_certificate_chain
        return _parse_certificate_chain(self, lines, i, line, line_number, certificate)
