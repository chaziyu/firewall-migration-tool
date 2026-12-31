from __future__ import annotations

from time import perf_counter

from fwmigrate.source_reporting.metrics import SourceReportMetrics

from ..model._collections import iter_source_collections
from ..model.config import FortiGateConfig
from ..compact_ast import CompactFortiGateTree
from .evaluation import EvaluationCache, use_evaluation_cache
from .generic import extract_section
from .registry import SECTIONS
from .result import ExtractionResult
from .section_index import SectionIndex
from .source_inventory import capture_source_objects
from .source_metadata import capture_source_metadata


def extract_fortigate_config(
    tree: CompactFortiGateTree,
    *,
    metrics: SourceReportMetrics | None = None,
) -> ExtractionResult:
    """Extract source state and release the supplied tree, including on failure."""
    index = None
    cache = None
    try:
        source = FortiGateConfig()
        started = perf_counter() if metrics is not None else None
        index = SectionIndex.build(tree)
        if metrics is not None:
            metrics.add("fortigate_section_index", (perf_counter() - started) * 1000)
            metrics.set_metadata("section_index_entries", len(index.entries))

        cache: EvaluationCache = {}
        with use_evaluation_cache(cache):
            started = perf_counter() if metrics is not None else None
            for spec in SECTIONS:
                if spec.handler:
                    domain = getattr(source, spec.destination[0])
                    for args in spec.invocations:
                        spec.handler(index, domain, *args)
                else:
                    extract_section(index, source, spec)
            if metrics is not None:
                metrics.add("fortigate_typed_extraction", (perf_counter() - started) * 1000)

            started = perf_counter() if metrics is not None else None
            source_objects = capture_source_objects(index)
            if metrics is not None:
                metrics.add("fortigate_source_evidence", (perf_counter() - started) * 1000)

        if metrics is not None:
            metrics.set_metadata("source_object_count", len(source_objects))
            metrics.set_metadata(
                "typed_object_count",
                sum(
                    len(items) for _, _, items in iter_source_collections(source)
                    if isinstance(items, (list, tuple))
                ),
            )

        return ExtractionResult(
            config=source,
            source_objects=source_objects,
            source_metadata=capture_source_metadata(tree, index=index),
        )
    finally:
        if cache is not None:
            cache.clear()
        index = None
        tree.release()
