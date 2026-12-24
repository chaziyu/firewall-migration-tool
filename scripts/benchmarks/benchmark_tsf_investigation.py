"""Measure synthetic TSF extraction, evidence verification and report rendering."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import random
import tempfile
import threading
from time import perf_counter
from zipfile import ZIP_DEFLATED, ZipFile

import psutil

from fwmigrate.tsf.extractor import cleanup_session, validate_and_extract
from fwmigrate.tsf.health_exports import excel_report, pdf_report, word_report
from fwmigrate.tsf.indexer import build_file_index, drop_index
from fwmigrate.tsf.tac_report import build_tac_sections, text_report


def make_archive(path, mib):
    rng = random.Random(43)
    counts = []
    with ZipFile(path, "w", ZIP_DEFLATED, compresslevel=1) as archive:
        for part in range(4):
            written = number = 0
            with archive.open(f"logs/{part}/show_log_system.txt", "w") as stream:
                while written < mib * 1024**2 // 4:
                    sample = "-".join(rng.randbytes(4).hex() for _ in range(8))
                    line = (f"2026-12-04 12:00:00 synthetic observation {number:08d} "
                            f"sample={sample} context={'x' * 80}\n").encode()
                    stream.write(line)
                    written += len(line)
                    number += 1
            counts.append(number)
    return counts


def measure(mib):
    process = psutil.Process()
    peak = [process.memory_info().rss]
    stop = threading.Event()

    def sample():
        while not stop.wait(0.05):
            peak[0] = max(peak[0], process.memory_info().rss)

    worker = threading.Thread(target=sample, daemon=True)
    worker.start()
    timings = {}
    try:
        with tempfile.TemporaryDirectory(prefix="synthetic-tsf-benchmark-") as tmp:
            root = Path(tmp)
            archive = root / "synthetic.zip"
            start = perf_counter()
            counts = make_archive(archive, mib)
            timings["generate_seconds"] = perf_counter() - start
            start = perf_counter()
            result = validate_and_extract(archive, sessions_root=root / "sessions")
            if not result.success:
                raise RuntimeError(result.error)
            try:
                index = build_file_index(result.session_id, result.session_path)
                timings["extract_index_seconds"] = perf_counter() - start
                payload = {"description": "Synthetic benchmark", "evidence": [
                    {"file": f"logs/{part}/show_log_system.txt", "line": counts[part]} for part in range(4)
                ]}
                start = perf_counter()
                sections = build_tac_sections(index, payload, {"filename": archive.name, "skipped_count": 0})
                timings["verify_seconds"] = perf_counter() - start
                sizes = {}
                for fmt, render in (("text", text_report), ("excel", excel_report), ("word", word_report), ("pdf", pdf_report)):
                    start = perf_counter()
                    content = (render(sections) if fmt == "text" else
                               render([], 0, 0, "", title="Firewall TAC Investigation Report", sections=sections))
                    timings[f"{fmt}_seconds"] = perf_counter() - start
                    sizes[fmt] = len(content)
                report = {"requested_mib": mib, "archive_bytes": archive.stat().st_size,
                          "expanded_bytes": sum(p.stat().st_size for p in result.session_path.rglob("*") if p.is_file()),
                          "lines": sum(counts), "report_bytes": sizes, "seconds": timings}
            finally:
                drop_index(result.session_id)
                cleanup_session(result.session_id, sessions_root=root / "sessions")
            report["session_cleaned"] = not result.session_path.exists()
    finally:
        stop.set()
        worker.join()
    report["peak_process_rss_bytes"] = peak[0]
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mib", type=int, nargs="+", default=[32, 128])
    args = parser.parse_args()
    if any(value < 4 or value > 256 for value in args.mib):
        parser.error("Each synthetic archive must be between 4 and 256 MiB.")
    print(json.dumps([measure(value) for value in args.mib], indent=2))


if __name__ == "__main__":
    main()
