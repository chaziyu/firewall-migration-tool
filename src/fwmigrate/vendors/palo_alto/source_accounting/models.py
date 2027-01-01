"""Vendor-owned extraction coverage, independent of preview and Excel."""

from collections import Counter
from dataclasses import dataclass

from ..identity import source_identity

@dataclass(frozen=True)
class PANDomainCoverage:
    domain: str
    source_records: int
    typed_objects: int
    status: str
    unknown_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class PANSourceAccounting:
    record_statuses: dict[tuple, str]
    coverage: tuple[PANDomainCoverage, ...]
    typed_counts: dict[str, int]
    source_domains: Counter
    extracted_domains: Counter
    domain_statuses: dict[str, tuple[str, ...]]
    typed_paths: frozenset[str]

    def inventory_status(self, record) -> str:
        return self.record_statuses[source_identity(record).record_key]

