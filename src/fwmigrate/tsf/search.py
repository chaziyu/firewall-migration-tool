"""Convenience search and ranking layer over fwmigrate.tsf.indexer."""

from __future__ import annotations

from dataclasses import dataclass

from .indexer import (
    MAX_CONTENT_FILE_BYTES,
    ContentMatch,
    FileEntry,
    IndexState,
    search_content,
    search_filenames,
)


@dataclass
class ContentGroup:
    """All content matches for a single file, ready for display."""

    entry: FileEntry
    matches: list[ContentMatch]
    total_lines: int = 0


def search_by_filename(state: IndexState, query: str) -> list[FileEntry]:
    """Search indexed file names and rank exact, prefix, then substring matches."""
    if not query.strip() or not state.file_index:
        return []

    q = query.strip().lower()
    results = search_filenames(state, query.strip())

    def _rank(entry: FileEntry) -> tuple[int, str]:
        name = entry.name.lower()
        if name == q:
            return (0, entry.rel_path)
        if name.startswith(q):
            return (1, entry.rel_path)
        return (2, entry.rel_path)

    return sorted(results, key=_rank)


def search_by_content(
    state: IndexState,
    query: str,
    max_results: int = 500,
) -> list[ContentGroup]:
    """Search indexed text contents and group hits by file sorted by hit count."""
    if not query.strip():
        return []

    raw_matches = search_content(state, query.strip(), max_results=max_results)
    groups: dict[str, list[ContentMatch]] = {}
    for match in raw_matches:
        groups.setdefault(match.rel_path, []).append(match)

    result: list[ContentGroup] = []
    for rel_path, matches in groups.items():
        entry = state.file_index.get(rel_path)
        if not entry:
            continue
        matches.sort(key=lambda m: m.line_number)
        result.append(ContentGroup(entry=entry, matches=matches, total_lines=len(matches)))

    result.sort(key=lambda g: -g.total_lines)
    return result


def content_index_status(state: IndexState) -> tuple[bool, float, str]:
    """Return (is_ready, progress_fraction, human_message) for UI status badges."""
    if state.content_ready:
        n = sum(
            1
            for e in state.file_index.values()
            if e.is_text and e.size_bytes <= MAX_CONTENT_FILE_BYTES
        )
        return True, 1.0, f"Content search ready — {n:,} searchable files."

    pct = int(state.content_progress * 100)
    n = len(state._content_lines)
    return (
        False,
        state.content_progress,
        f"Content indexing in progress… {pct}%  ({n:,} files indexed so far)",
    )
