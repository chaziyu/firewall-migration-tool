"""Builds in-memory file indexes and performs on-demand parallel content search."""

from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import os
from pathlib import Path
import threading
from typing import Iterator

from .file_preview import BINARY_EXTENSIONS, PreviewResult, preview_file
from fwmigrate.native_runtime import load_extension

_tsf_native = load_extension("fwmigrate.tsf._tsf_native")

TEXT_EXTENSIONS: frozenset[str] = frozenset({
    ".txt",
    ".log",
    ".xml",
    ".cfg",
    ".conf",
    ".csv",
    ".json",
    ".out",
    ".html",
    ".htm",
    ".ini",
    ".yaml",
    ".yml",
    ".sh",
    ".py",
    ".md",
    ".rst",
    ".tsv",
    ".properties",
    ".env",
})

MAX_CONTENT_FILE_BYTES = 50 * 1024 * 1024  # 50 MB — skip larger files
BINARY_DETECT_BYTES = 8192
MAX_TOTAL_INDEX_FILES = 50_000
_ROTATED_SUFFIXES: frozenset[str] = frozenset({".old", ".bak", ".prev"})


def _is_text_candidate(name: str, ext: str) -> bool:
    if ext in BINARY_EXTENSIONS:
        return False
    if ext in TEXT_EXTENSIONS:
        return True
    lowered = name.lower()
    if lowered.endswith(",v"):
        return True
    if ext in _ROTATED_SUFFIXES or (len(ext) > 1 and ext[1:].isdigit()):
        stem_ext = Path(Path(lowered).stem).suffix
        return stem_ext in TEXT_EXTENSIONS
    return False


@dataclass
class FileEntry:
    """Metadata for one extracted file inside a TSF session."""

    rel_path: str
    abs_path: Path
    size_bytes: int
    is_text: bool
    parent_dir: str
    name: str


@dataclass
class ContentMatch:
    """Single line hit produced by TSF content search."""

    rel_path: str
    line_number: int
    line_text: str


@dataclass
class IndexState:
    """Thread-safe file index and on-demand search state for a TSF session."""

    session_id: str
    session_root: Path
    file_index: dict[str, FileEntry] = field(default_factory=dict)
    dir_children: dict[str, list[str]] = field(default_factory=dict)

    content_ready: bool = True
    content_progress: float = 1.0
    content_error: str = ""
    cancelled: bool = False
    parallel_search: bool = True
    _content_lines: dict[str, list[tuple[int, str]]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _preview_cache: OrderedDict[str, PreviewResult] = field(default_factory=OrderedDict)

    def preview(self, entry: FileEntry) -> PreviewResult:
        # Extracted session files are immutable for the lifetime of the index.
        with self._lock:
            cached = self._preview_cache.get(entry.rel_path)
            if cached is not None:
                self._preview_cache.move_to_end(entry.rel_path)
                return cached
        result = preview_file(entry.abs_path)
        if result.success:
            with self._lock:
                if not self.cancelled:
                    self._preview_cache[entry.rel_path] = result
                    while len(self._preview_cache) > 16:
                        self._preview_cache.popitem(last=False)
        return result


_indexes: dict[str, IndexState] = {}
_index_lock = threading.Lock()


def build_file_index(session_id: str, session_root: Path) -> IndexState:
    """Synchronously walk session_root and build the file + directory index."""
    state = IndexState(session_id=session_id, session_root=session_root)
    root = session_root.resolve()
    count = 0

    for abs_path in _walk(root):
        if count >= MAX_TOTAL_INDEX_FILES:
            break

        try:
            stat_res = abs_path.stat()
        except OSError:
            continue

        rel = str(abs_path.relative_to(root)).replace("\\", "/")
        ext = abs_path.suffix.lower()
        parent = str(abs_path.parent.relative_to(root)).replace("\\", "/")
        if parent == ".":
            parent = ""

        entry = FileEntry(
            rel_path=rel,
            abs_path=abs_path,
            size_bytes=stat_res.st_size,
            is_text=_is_text_candidate(abs_path.name, ext),
            parent_dir=parent,
            name=abs_path.name,
        )
        state.file_index[rel] = entry

        if parent not in state.dir_children:
            state.dir_children[parent] = []
        state.dir_children[parent].append(rel)

        _ensure_dir_ancestors(state, parent)
        count += 1

    with _index_lock:
        _indexes[session_id] = state

    return state


def start_content_indexing(session_id: str) -> None:
    """Mark content search ready for session_id (on-demand search needs no pre-index)."""
    with _index_lock:
        state = _indexes.get(session_id)
    if state is None:
        return
    state.content_ready = True
    state.content_progress = 1.0


def get_index(session_id: str) -> IndexState | None:
    """Return the IndexState for a session, or None if not found."""
    with _index_lock:
        return _indexes.get(session_id)


def drop_index(session_id: str) -> None:
    """Remove a session's index from memory and mark cancelled."""
    with _index_lock:
        state = _indexes.pop(session_id, None)
    if state is not None:
        state.cancelled = True


def search_filenames(state: IndexState, query: str) -> list[FileEntry]:
    """Case-insensitive substring search across all indexed file names."""
    if not query:
        return []
    q = query.lower()
    results = [e for e in state.file_index.values() if q in e.name.lower()]
    return sorted(results, key=lambda e: e.rel_path.lower())


def search_content(
    state: IndexState,
    query: str,
    max_results: int = 500,
) -> list[ContentMatch]:
    """Case-insensitive on-demand parallel substring search across indexed text files."""
    if not query or max_results <= 0 or state.cancelled:
        return []

    candidates = sorted(
        (
            e
            for e in state.file_index.values()
            if e.is_text and 0 < e.size_bytes <= MAX_CONTENT_FILE_BYTES
        ),
        key=lambda e: e.size_bytes,
    )
    if not candidates:
        return []

    q_lower = query.lower()
    if _tsf_native is not None and q_lower.isascii():
        raw_hits = _tsf_native.search_files(
            [(e.rel_path, str(e.abs_path)) for e in candidates],
            q_lower,
            max_results,
        )
        return [
            ContentMatch(rel_path=rel, line_number=ln, line_text=text)
            for rel, ln, text in raw_hits
        ]

    q_ascii = q_lower.encode("ascii") if q_lower.isascii() else None
    stop_event = threading.Event()

    def _scan_file(entry: FileEntry) -> list[ContentMatch]:
        if stop_event.is_set() or state.cancelled:
            return []
        try:
            with entry.abs_path.open("rb") as fh:
                head = fh.read(BINARY_DETECT_BYTES)
                if not head or _is_binary(head):
                    return []
                raw = head + fh.read()
        except OSError:
            return []

        if q_ascii is not None and q_ascii not in raw.lower():
            return []

        text = raw.decode("utf-8", errors="replace")
        if q_ascii is None and q_lower not in text.lower():
            return []

        matches: list[ContentMatch] = []
        for line_no, line in enumerate(text.splitlines(), 1):
            if stop_event.is_set() or state.cancelled:
                break
            if q_lower in line.lower():
                matches.append(
                    ContentMatch(
                        rel_path=entry.rel_path,
                        line_number=line_no,
                        line_text=line.strip(),
                    )
                )
                if len(matches) >= max_results:
                    break
        return matches

    results: list[ContentMatch] = []
    if not state.parallel_search:
        for entry in candidates:
            results.extend(_scan_file(entry))
            if len(results) >= max_results:
                break
        return results[:max_results]
    max_workers = min(8, max(2, os.cpu_count() or 4))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_scan_file, entry) for entry in candidates]
        for future in as_completed(futures):
            file_matches = future.result()
            if not file_matches:
                continue
            results.extend(file_matches)
            if len(results) >= max_results:
                stop_event.set()
                break

    return results[:max_results]


def list_dir(state: IndexState, dir_path: str) -> tuple[list[str], list[FileEntry]]:
    """Return sorted (subdirs, files) for dir_path within the index."""
    children_rels = state.dir_children.get(dir_path, [])

    subdirs: set[str] = set()
    files: list[FileEntry] = []

    for rel in children_rels:
        entry = state.file_index.get(rel)
        if entry:
            files.append(entry)
        else:
            subdirs.add(rel)

    prefix = (dir_path + "/") if dir_path else ""
    for key in state.dir_children:
        if key == dir_path:
            continue
        if key.startswith(prefix):
            rest = key[len(prefix) :]
            if "/" not in rest and rest:
                subdirs.add(key)

    return (
        sorted(subdirs),
        sorted(files, key=lambda e: e.name.lower()),
    )


def _walk(root: Path) -> Iterator[Path]:
    """Yield all file paths under root while rejecting symlinks escaping root."""
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        for fn in filenames:
            fp = dp / fn
            try:
                fp.resolve().relative_to(root)
                yield fp
            except ValueError:
                pass


def _ensure_dir_ancestors(state: IndexState, rel_dir: str) -> None:
    parts = rel_dir.split("/") if rel_dir else []
    for i in range(len(parts)):
        parent = "/".join(parts[:i]) if i > 0 else ""
        child = "/".join(parts[: i + 1])
        if parent not in state.dir_children:
            state.dir_children[parent] = []
        if child not in state.dir_children[parent]:
            state.dir_children[parent].append(child)


def _is_binary(data: bytes) -> bool:
    if _tsf_native is not None:
        return bool(_tsf_native.is_binary(data))
    sample = data[:BINARY_DETECT_BYTES]
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    non_text = sum(1 for b in sample if b < 9 or (13 < b < 32 and b not in (9, 10, 13)))
    return (non_text / len(sample)) > 0.10
