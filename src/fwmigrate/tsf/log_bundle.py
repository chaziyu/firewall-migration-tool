"""Read selected diagnostic text members from ZIP/TAR bundles without extracting to disk."""

from __future__ import annotations

from pathlib import PurePosixPath
import tarfile
import zipfile

from .readable_logs import scan

MAX_BYTES = 32 * 1024 * 1024
MAX_ROWS = 50000


def eligible(name: str) -> bool:
    """Return True if archive member path is safe and looks like a diagnostic text log."""
    p = PurePosixPath(name)
    return (
        not p.is_absolute()
        and ".." not in p.parts
        and (
            p.suffix.lower() in (".txt", ".log", ".csv", ".out")
            or p.name.lower().startswith(("pangps", "pangpa", "forticlient"))
        )
    )


def bundle(stream, name: str) -> tuple[list[dict], bool]:
    """Scan eligible diagnostic text files inside an in-memory .zip or .tar/.tgz stream."""
    rows: list[dict] = []
    limited = False
    budget = MAX_BYTES

    def read_member(member: str, size: int, opener) -> None:
        nonlocal budget, limited
        if not eligible(member):
            return
        if size > budget or len(rows) >= MAX_ROWS:
            limited = True
            return
        budget -= size
        with opener() as fh:
            batch, partial = scan(fh, member, max_bytes=size, max_rows=MAX_ROWS - len(rows))
        rows.extend(batch)
        limited |= partial

    if name.lower().endswith(".zip"):
        with zipfile.ZipFile(stream) as zf:
            for idx, member_info in enumerate(zf.infolist()):
                if idx >= 2000:
                    limited = True
                    break
                if not member_info.is_dir() and not (member_info.flag_bits & 1):
                    read_member(member_info.filename, member_info.file_size, lambda m=member_info: zf.open(m))
    else:
        with tarfile.open(fileobj=stream, mode="r|*") as tf:
            expanded = 0
            for idx, member_info in enumerate(tf):
                expanded += member_info.size
                if idx >= 2000 or expanded > MAX_BYTES:
                    limited = True
                    break
                if member_info.isfile():
                    read_member(member_info.name, member_info.size, lambda m=member_info: tf.extractfile(m))

    return rows, limited
