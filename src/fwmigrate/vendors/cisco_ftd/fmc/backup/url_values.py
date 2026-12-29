"""Conservative URL literal preservation for archived FMC configuration."""
import re

_URL = re.compile(
    r"(?:https?://)?(?:\*\.)?(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+(?:/[A-Za-z0-9_./-]*)?"
)


def archived_url_literal(value):
    """Keep the source spelling. A leading wildcard has unverified matching semantics."""
    if isinstance(value, str) and len(value) <= 1024 and _URL.fullmatch(value):
        return value
    return None


def archived_unverified_host_pattern(value):
    """Retain bounded bare host-shaped source text without assigning URL semantics."""
    if not isinstance(value, str) or len(value) > 253 or not (value.startswith(".") or "_" in value):
        return None
    labels = value.removeprefix(".").split(".")
    if len(labels) < 2 or not all(re.fullmatch(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?", label)
                                  for label in labels):
        return None
    return value


def archived_url_list_text(value):
    """Read bounded line-oriented list data, ignoring comment lines."""
    if not isinstance(value, str) or len(value) > 2 * 1024**2:
        return None
    entries = []
    skipped = 0
    lines = value.splitlines()
    for line in lines[:4096]:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if entry := archived_url_literal(line):
            entries.append(entry)
        else:
            skipped += 1
    return {"entries": entries, "unverified_line_count": skipped + max(0, len(lines) - 4096),
            "matching_semantics_verified": False}
