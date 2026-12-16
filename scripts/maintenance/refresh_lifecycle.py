"""Refresh public lifecycle snapshots without changing verified hardware fields.

Run from repository root: python scripts/maintenance/refresh_lifecycle.py --write
Default is dry run. Runtime user caches are not touched.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile

from fwmigrate.analysis.maintenance import lifecycle as lc


def update_catalog(path, changes, *, write):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not changes(data):
        return
    data["updated_at"] = datetime.now(timezone.utc).date().isoformat()
    if path == lc._PA_CATALOG_PATH and not lc._valid_pa_catalog(data):
        raise ValueError("Invalid PAN-OS candidate")
    print(f"{'Updating' if write else 'Would update'} {path.name}")
    if not write:
        return
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".lifecycle-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def refresh(write=False):
    fetchers = {
        "endoflife": lc._fetch_endoflife_branches,
        "rss": lc._fetch_fortinet_rss_latest,
        lc._PA_LIVE_SOURCE: lc._fetch_panos_endoflife_branches,
    }
    results = {}
    failures = []
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {name: pool.submit(fetch) for name, fetch in fetchers.items()}
        for name, future in futures.items():
            try:
                result = future.result()
                if not lc._valid_cached_source_data(name, result):
                    raise ValueError("Invalid source response")
                results[name] = result
            except Exception as exc:
                failures.append(name)
                print(f"{name}: {type(exc).__name__}; retaining snapshot")
    def fortigate(data):
        changed = False
        for branch, fields in results.get("endoflife", {}).items():
            entry = data["branches"].setdefault(branch, {})
            for field in ("release_date", "eoes", "eos"):
                value = fields.get(field)
                provenance = entry.setdefault("field_provenance", {})
                if value and provenance.get(field, {}).get("verification_status") != "verified" and entry.get(field) != value:
                    entry[field] = value
                    provenance[field] = {"source": lc._ENDOFLIFE_URL, "verification_status": "source_snapshot"}
                    changed = True
        for branch, version in results.get("rss", {}).items():
            entry = data["branches"].setdefault(branch, {})
            old = lc._parse_version_tuple(entry.get("latest"))
            if old is None or lc._parse_version_tuple(version) > old:
                entry["latest"] = version
                entry.setdefault("field_provenance", {})["latest"] = {"source": lc._FORTINET_RSS_URL, "verification_status": "source_snapshot"}
                changed = True
        return changed
    def panos(data):
        changed = False
        for branch, fields in results.get(lc._PA_LIVE_SOURCE, {}).items():
            version = fields.get("latest")
            if not version:
                continue
            entry = data["branches"].setdefault(branch, {"field_verification": {}})
            verification = entry.setdefault("field_verification", {})
            if verification.get("latest") == "verified":
                continue
            if (entry.get("latest"), entry.get("latest_date")) != (version, fields.get("latest_date")):
                entry["latest"] = version
                entry["latest_date"] = fields.get("latest_date")
                verification["latest"] = verification["latest_date"] = "source_snapshot"
                entry["firmware_source"] = {"feed": lc._PA_ENDOFLIFE_URL, "retrieved_at": datetime.now(timezone.utc).isoformat()}
                changed = True
        return changed
    update_catalog(lc._CATALOG_PATH, fortigate, write=write)
    update_catalog(lc._PA_CATALOG_PATH, panos, write=write)
    return 1 if failures else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    raise SystemExit(refresh(args.write))
