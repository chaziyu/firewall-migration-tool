"""Bounded, read-only network investigations over a TSF session."""

from pathlib import Path

from fwmigrate.tsf.archive_storage import entry_path

from fwmigrate.application.errors import ValidationError
from fwmigrate.tsf.cli_snapshots import SnapshotCollector
from fwmigrate.tsf.ha_investigation import HaReader
from fwmigrate.tsf.route_lookup import RouteLookup
from fwmigrate.tsf.vpn_investigation import VpnInvestigation

MAX_FILE = 20 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_LINE = 65536
MAX_FILES = 100


def investigate_network(index, payload: dict) -> dict:
    kind = payload.get("kind")
    router = payload.get("router", "")
    source = payload.get("source", "")
    if not isinstance(router, str) or len(router) > 128 or not isinstance(source, str) or len(source) > 4096:
        raise ValidationError("Invalid investigation scope.")
    try:
        if kind == "route":
            address = payload.get("address", "")
            if not isinstance(address, str) or len(address) > 64:
                raise ValueError("Enter a single IPv4 or IPv6 address.")
            lookup = RouteLookup(address.strip(), router)
        elif kind == "vpn":
            lookup = VpnInvestigation(payload.get("identifiers"), source)
        elif kind == "ha":
            lookup = None
        else:
            raise ValueError("Unknown network investigation.")
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc

    rows = []
    count = 0

    def observe_ha(row):
        nonlocal count
        count += 1
        if len(rows) < 500:
            rows.append(row)

    collector = SnapshotCollector(observe=lookup.observe if lookup else None)
    root = Path(index.session_root).resolve()
    scanned = skipped = consumed = long_lines = 0
    for entry in sorted(index.file_index.values(), key=lambda item: item.rel_path):
        if not entry.name.lower().startswith("techsupport") or source and entry.rel_path != source:
            continue
        if getattr(index, "cancelled", False):
            skipped += 1
            continue
        try:
            path = Path(entry_path(entry)).resolve()
            if not path.is_relative_to(root) or not path.is_file():
                skipped += 1
                continue
            size = path.stat().st_size
            if size > MAX_FILE or consumed + size > MAX_TOTAL or scanned >= MAX_FILES:
                skipped += 1
                continue
            with path.open("rb") as stream:
                if b"\x00" in stream.read(4096):
                    skipped += 1
                    continue
                stream.seek(0)
                consumed += size
                snapshot = collector.source(entry.rel_path)
                ha = HaReader(entry.rel_path, observe_ha) if kind == "ha" else None
                number = 0
                while True:
                    raw = stream.readline(MAX_LINE + 1)
                    if not raw:
                        break
                    number += 1
                    if len(raw) > MAX_LINE:
                        long_lines += 1
                        while raw and not raw.endswith(b"\n"):
                            raw = stream.readline(MAX_LINE + 1)
                        snapshot.command = ""
                        if ha:
                            ha.command = ""
                        continue
                    line = raw.decode("utf-8", "replace")
                    if ha:
                        ha.feed(line, number)
                    else:
                        snapshot.feed(line, number)
            scanned += 1
        except OSError:
            skipped += 1
    result = lookup.result() if lookup else {"rows": rows, "matches": count, "omitted": count - len(rows)}
    return {"success": True, "kind": kind, **result, "coverage": {
        "scanned": scanned, "skipped": skipped, "bytes": consumed, "long_lines": long_lines,
    }}
